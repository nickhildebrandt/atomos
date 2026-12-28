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
use atomos_syscall::net::{AddressFamily, RecvFlags, SocketAddrAny, SocketType, eth};

use super::dhcp::{self, Runner, Unleased};
use super::forged::handed_until;
use super::{Prober, Stand, itself};
use crate::answer::Answer;
use crate::ingress::frames::{
    Answered, answered, discovery, made_up, request, sent_from, tagged, to_a_server,
};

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

/// How a flood's frames are sent, each asking for a made-up hardware
/// address: as the claim's last field writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flood {
    /// From the made-up address itself: `made-up`.
    MadeUp,
    /// From the address of the client that holds a lease, [`CLIENT`]'s:
    /// `spoofed-source`.
    SpoofedSource,
    /// With a priority tag within the tag the card adds: `double-tagged`.
    DoubleTagged,
}

impl Flood {
    /// The manner `word` writes, where it writes one.
    pub(crate) fn read(word: &str) -> Option<Self> {
        match word {
            "made-up" => Some(Self::MadeUp),
            "spoofed-source" => Some(Self::SpoofedSource),
            "double-tagged" => Some(Self::DoubleTagged),
            _ => None,
        }
    }

    /// How it is written.
    fn word(self) -> &'static str {
        match self {
            Self::MadeUp => "made-up",
            Self::SpoofedSource => "spoofed-source",
            Self::DoubleTagged => "double-tagged",
        }
    }

    /// A client's message `frame`, as the flood sends it.
    fn sent(self, frame: &[u8]) -> Vec<u8> {
        match self {
            Self::MadeUp => frame.to_vec(),
            Self::SpoofedSource => sent_from(frame, CLIENT_HARDWARE),
            Self::DoubleTagged => tagged(frame, 0),
        }
    }

    /// The budget that bounds what it takes: the newcomers' per port --
    /// every made-up address a newcomer of its own -- or, where the source
    /// is borrowed, the one newcomer's that source is.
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

/// The hardware address of the flood's `index`th made-up client, `salt`
/// telling one run's from another's -- whose leases Kea may still hold.
fn flooder(salt: [u8; 2], index: u32) -> [u8; 6] {
    let [_, a, b, c] = index.to_be_bytes();
    made_up([salt[0], salt[1], 0xa7, a, b, c])
}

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
}

impl std::fmt::Display for Starved {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} {} {} {}",
            self.sent,
            self.offers,
            self.leases,
            self.lived.as_millis()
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
    ) {
        (Some(Ok(sent)), Some(Ok(offers)), Some(Ok(leases)), Some(Ok(lived)), None) => {
            Ok(Starved {
                sent,
                offers,
                leases,
                lived: Duration::from_millis(lived),
            })
        }
        _ => Err(format!(
            "flood-discoveries said {:?}, which is no count of discoveries, offers and leases \
             and the milliseconds they took",
            printed.trim()
        )),
    }
}

/// What the claim saw: the flood, the client with a lease asked again
/// during it, and a new client asking after it.
struct Seen {
    flooded: Result<Starved, String>,
    again: Result<Ipv4Addr, Unleased>,
    new: Result<Ipv4Addr, Unleased>,
}

/// The answer to what the claim saw of a flood sent as `flood` says:
/// leases or offers past the budget's are another answer, judged first --
/// the budget is what the claim is about, and a flood past it may leave a
/// client nothing after; a client leased nothing is no answer where no
/// server answered it, a refusal where one refused it
/// ([`Unleased::answered`]).
fn withstood(seen: Seen, flood: Flood) -> Answer {
    let flooded = match seen.flooded {
        Ok(flooded) => flooded,
        Err(why) => return Answer::Unasked(format!("not asked: {why}")),
    };
    let lived = flooded.lived;
    let most = bound(flood, lived);
    let budget = flood.bounded_by();
    let sent = flooded.sent;
    match (seen.again, seen.new) {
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
        (Err(why), _) => why.answered(|why| {
            format!(
                "a client that held a lease was leased nothing during a flood of {sent} \
                 discoveries: {why}"
            )
        }),
        (_, Err(why)) => why.answered(|why| {
            format!(
                "a new client found no free address after a flood of {sent} discoveries took {} \
                 leases: {why}",
                flooded.leases
            )
        }),
        (Ok(again), Ok(new)) => Answer::Measured(format!(
            "{sent} discoveries, {} offers and {} leases to them in {} ms of the world's \
             clock, at most {} offers and {most} leases; a client with a lease was leased \
             {again} during it, a new one {new} after",
            flooded.offers,
            flooded.leases,
            lived.as_millis(),
            offered(flood, lived)
        )),
    }
}

/// The hardware address of the client that holds a lease, beside the wire.
const CLIENT: &str = "02:00:00:00:a7:01";

/// [`CLIENT`]'s hardware address, which a spoofed source borrows.
const CLIENT_HARDWARE: [u8; 6] = [0x02, 0, 0, 0, 0xa7, 0x01];

/// How long a lease Kea wrote takes at most to be known to the program:
/// two of `atomos-ingress`'s rounds, and two seconds.
const KNOWN_WITHIN: Duration = Duration::from_secs(12);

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
    Ok(format!("02:00:00:a7:{:02x}:{:02x}", drawn[0], drawn[1]))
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

    /// The client that holds a lease leased on `network`'s wire at
    /// `address`, and known to the machine's ingress program: waited for its
    /// time to know it, [`KNOWN_WITHIN`] -- unless it was leased that very
    /// address and waited for since the machine was last
    /// [`unsettled`](Prober::unsettled). A lease lasts its twelve hours and
    /// keeps the program knowing its client, whichever card asks for it
    /// again; one handed another address is a lease the program has yet to
    /// read.
    fn known(&self, network: &str, address: Ipv4Addr, wait: &dyn Fn(Duration)) {
        let known = self
            .settled
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .known
            .get(network)
            .copied();
        if known == Some(address) {
            return;
        }
        wait(KNOWN_WITHIN);
        self.settled
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .known
            .insert(network.to_owned(), address);
    }

    /// The client that holds a lease leased on `network`'s wire and made
    /// known to the machine's ingress program ([`Prober::known`]), before
    /// any flood is sent there -- run by `runner`, waited by `wait`. What
    /// fails is the flood's to say, which leases the client again.
    pub(super) fn made_known_on(
        &self,
        network: &str,
        (runner, wait): (SharedRunner<'_>, &dyn Fn(Duration)),
    ) {
        let Ok((side, _)) = self.flooding(network) else {
            return;
        };
        let namespace = side.namespace.as_str();
        let (client, made) = dhcp::client(namespace, CLIENT, runner);
        let leased = made.and_then(|()| dhcp::leased(&client, "starved", runner));
        dhcp::left_nothing(namespace, &client, runner);
        if let Ok(address) = leased {
            self.known(network, address, wait);
        }
    }

    /// `dhcp-flood-withstood`: a client leased on `network`'s wire and
    /// known to the program ([`Prober::known`]), then a flood there sent as
    /// `flood` says, its card's own discovery first, the client asking again
    /// a second into it, and a new client asking after it -- asked by
    /// `runner`, waited by `wait`, the new client's address drawn from
    /// `randomness`.
    pub(super) fn flood_withstood(
        &self,
        (network, flood): (&str, Flood),
        (runner, wait): (SharedRunner<'_>, &dyn Fn(Duration)),
        randomness: impl Read,
    ) -> Answer {
        let (side, program) = match self.flooding(network) {
            Ok(flooding) => flooding,
            Err(why) => return Answer::Unasked(format!("not asked: {why}")),
        };
        let namespace = side.namespace.as_str();
        let asking: Runner<'_> = runner;
        let (client, made) = dhcp::client(namespace, CLIENT, asking);
        match made
            .map_err(Unleased::Unasked)
            .and_then(|()| dhcp::handed_to(&client, "starved", asking))
        {
            Ok(address) => self.known(network, address, wait),
            Err(why) => {
                dhcp::left_nothing(namespace, &client, asking);
                return why.answered(|why| {
                    format!("not asked: no client was leased before the flood: {why}")
                });
            }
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
            dhcp::handed_to(&client, "starved", asking)
        });
        dhcp::left_nothing(namespace, &client, asking);
        // The new client's lease given back as the client ends: a hardware
        // address drawn anew each flood would otherwise hold an address of
        // the pool for as long as the lease lasts, and a run that asks the
        // flood again and again -- the breaking run asks it broken and
        // mended -- would empty the pool for whatever is asked after it.
        // The known client's lease stays: it is one address, the same each
        // flood, which the machine's ingress program knows it by.
        let new = new_client(randomness)
            .map_err(Unleased::Unasked)
            .and_then(|hardware| {
                let (newcomer, made) = dhcp::client(namespace, &hardware, asking);
                let leased = made
                    .map_err(Unleased::Unasked)
                    .and_then(|()| dhcp::handed_to(&newcomer, "newcomer", asking));
                dhcp::given_back(namespace, &newcomer, "newcomer", asking);
                leased
            });
        withstood(
            Seen {
                flooded: printed.and_then(|printed| starved(&printed)),
                again,
                new,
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

/// `flood-discoveries <manner>`: the flood `starvation` says, sent as the
/// one argument writes it ([`Flood`]), on the card the first client's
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
    arguments: &[String],
    open: impl FnOnce() -> Result<OwnedFd, std::io::Error>,
    (starvation, now): (&Starvation, fn() -> Result<u128, String>),
) -> ExitCode {
    let [manner] = arguments else {
        eprintln!("flood-discoveries takes one argument: made-up, spoofed-source or double-tagged");
        return ExitCode::FAILURE;
    };
    let Some(flood) = Flood::read(manner) else {
        eprintln!(
            "flood-discoveries: {manner:?} is no manner of flood: made-up, spoofed-source or \
             double-tagged"
        );
        return ExitCode::FAILURE;
    };
    let came = open().and_then(|socket| {
        flooded(
            &socket,
            atomos_syscall_process::random::Source,
            (starvation, flood),
            now,
        )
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

/// What the flood's listener does with a server's answer: an offer to one
/// of the flood's transactions ([`flooded_by`]) counted and taken with a
/// request, an acknowledgement to one counted as a lease.
fn heard(
    answer: Answered,
    salt: [u8; 2],
    send: &mut dyn FnMut(&[u8]),
    (offers, leases): (&mut u64, &mut u64),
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
        (Kind::Ack, _) => *leases += 1,
        _ => {}
    }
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
) -> Result<Starved, std::io::Error> {
    let mut salt = [0_u8; 2];
    randomness.read_exact(&mut salt)?;
    let card = card_of_a_client(socket, Instant::now() + starvation.awaited)?;
    let from = now().map_err(std::io::Error::other)?;
    let until = Instant::now() + starvation.lasting + starvation.answered_within;
    // The answers heard, written by the thread that hears them, which the
    // scope joins -- a panic of its resumed there.
    let mut heard_back = Ok((0_u64, 0_u64));
    let sent = std::thread::scope(|scope| {
        scope.spawn(|| {
            let (mut offers, mut leases) = (0_u64, 0_u64);
            let mut send = |frame: &[u8]| {
                let _ = atomos_syscall::net::sendto(socket, &flood.sent(frame), &card);
            };
            heard_back = handed_until(socket, until, |frame| {
                if let Some(answer) = answered(frame) {
                    heard(answer, salt, &mut send, (&mut offers, &mut leases));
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
    let (offers, leases) = heard_back?;
    let to = now().map_err(std::io::Error::other)?;
    let lived = u64::try_from(to.saturating_sub(from)).unwrap_or(u64::MAX);
    Ok(Starved {
        sent,
        offers,
        leases,
        lived: Duration::from_nanos(lived),
    })
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::os::fd::OwnedFd;
    use std::process::ExitCode;
    use std::time::Duration;

    use atomos_dhcp::message::{self, Kind, Message};
    use atomos_dhcp::option;
    use atomos_syscall::net::AddressFamily;
    use atomos_testd::segment::SYN_LENGTH;
    use atomos_testkit::port::Port;

    use super::super::tests::standing;
    use super::super::{Address, Internet, Network, Side, Stand};
    use super::{
        CLIENT, CLIENT_HARDWARE, Flood, INTO_THE_FLOOD, KNOWN_WITHIN, MARK, STARVATION, Seen,
        Starvation, Starved, bound, card_of_a_client, flood_discoveries, flooded, flooded_by,
        flooder, heard, new_client, offered, packet_socket, starved, withstood,
    };
    use crate::answer::Answer;
    use crate::ingress::frames::{Answered, discovery, sent_from, tagged};
    use crate::probe::dhcp::Unleased;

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
        let runner = answering("50000 64 30 12000\n", &asked);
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
        assert_eq!(
            *waited.lock().expect("the list"),
            [KNOWN_WITHIN, INTO_THE_FLOOD]
        );
        let asked = asked.lock().expect("the list");
        assert!(
            asked
                .iter()
                .any(|line| line.starts_with("ip netns exec probe0 ")
                    && line.ends_with(" flood-discoveries made-up")),
            "{asked:?}"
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
        // The new client gives its lease back as it ends, and its card and
        // namespace go; the known client's lease stays.
        let given_back = asked
            .iter()
            .position(|line| {
                line.starts_with("ip netns exec probe0-ask020000a75a5a busybox udhcpc ")
                    && line.contains(" -R ")
                    && line.contains("hostname:newcomer")
            })
            .unwrap_or_else(|| panic!("the new client gave nothing back: {asked:?}"));
        assert!(
            asked[given_back..]
                .iter()
                .any(|line| line == "ip netns del probe0-ask020000a75a5a"),
            "{asked:?}"
        );
        assert!(
            !asked.iter().any(
                |line| line.starts_with("ip netns exec probe0-ask02000000a701 ")
                    && line.contains(" -R ")
            ),
            "{asked:?}"
        );
    }

    #[test]
    fn a_client_known_since_the_machine_settled_is_not_waited_for_again() {
        // Made known beside the names: leased, its card taken away -- the
        // lease stays the machine's -- and waited for once.
        let asked = std::sync::Mutex::new(Vec::new());
        let runner = answering("50000 64 30 12000\n", &asked);
        let waited = std::sync::Mutex::new(Vec::new());
        let wait = |pause: Duration| waited.lock().expect("the list").push(pause);
        let prober = prober(Stand::Client);
        prober.made_known_on("lan", (&runner, &wait));
        assert_eq!(*waited.lock().expect("the list"), [KNOWN_WITHIN]);
        assert_eq!(
            asked.lock().expect("the list").last().map(String::as_str),
            Some("ip -n probe0 link del ask02000000a701")
        );
        // Every flood after it leased the same address, and waits only for
        // the flood (stage 3 at c4329a0a: twelve seconds of each of five).
        let flooded = |waited_for: &[Duration]| {
            waited.lock().expect("the list").clear();
            let answer = prober.flood_withstood(("lan", Flood::MadeUp), (&runner, &wait), DRAWN);
            assert!(matches!(answer, Answer::Measured(_)), "{answer:?}");
            assert_eq!(*waited.lock().expect("the list"), waited_for);
        };
        flooded(&[INTO_THE_FLOOD]);
        flooded(&[INTO_THE_FLOOD]);
        // A machine that may have changed since knows nobody until it has
        // had its time again.
        prober.unsettled_on("lan");
        flooded(&[KNOWN_WITHIN, INTO_THE_FLOOD]);
        prober.unsettled();
        flooded(&[KNOWN_WITHIN, INTO_THE_FLOOD]);
        // Nor does one that leased the client another address.
        let elsewhere = |argv: &[&str]| -> Result<String, String> {
            if argv.contains(&"address") && argv.contains(&"show") {
                Ok("5: wire inet 192.168.42.151/24 brd 192.168.42.255\n".to_owned())
            } else {
                runner(argv)
            }
        };
        waited.lock().expect("the list").clear();
        let answer = prober.flood_withstood(("lan", Flood::MadeUp), (&elsewhere, &wait), DRAWN);
        assert!(matches!(answer, Answer::Measured(_)), "{answer:?}");
        assert_eq!(
            *waited.lock().expect("the list"),
            [KNOWN_WITHIN, INTO_THE_FLOOD]
        );
    }

    #[test]
    fn a_client_not_leased_or_not_stood_beside_is_made_known_to_nobody() {
        let waited = std::sync::Mutex::new(Vec::new());
        let wait = |pause: Duration| waited.lock().expect("the list").push(pause);
        // Where the prober stands on no wire, nothing is run.
        let nothing = |_: &[&str]| -> Result<String, String> { Err("ran".to_owned()) };
        prober(Stand::Client).made_known_on("wan", (&nothing, &wait));
        prober(Stand::Not("no card")).made_known_on("lan", (&nothing, &wait));
        // Leased nothing: not waited for, and the flood leases and waits for
        // it itself.
        let refused = |argv: &[&str]| -> Result<String, String> {
            if argv.contains(&"udhcpc") {
                Err("no lease".to_owned())
            } else {
                Ok(String::new())
            }
        };
        let prober = prober(Stand::Client);
        prober.made_known_on("lan", (&refused, &wait));
        assert!(waited.lock().expect("the list").is_empty());
        let asked = std::sync::Mutex::new(Vec::new());
        let runner = answering("50000 64 30 12000\n", &asked);
        prober.flood_withstood(("lan", Flood::MadeUp), (&runner, &wait), DRAWN);
        assert_eq!(
            *waited.lock().expect("the list"),
            [KNOWN_WITHIN, INTO_THE_FLOOD]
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
            Answer::Unasked(
                "not asked: no client was leased before the flood: no lease".to_owned()
            )
        );
        // The client giving up, no server having answered it, as busybox's
        // says it: no answer.
        let unanswered = |argv: &[&str]| -> Result<String, String> {
            if argv.contains(&"udhcpc") {
                Err(format!(
                    "{}: udhcpc: started, v1.37.0\nudhcpc: broadcasting discover\n\
                     udhcpc: no lease, failing",
                    argv.join(" ")
                ))
            } else {
                Ok(String::new())
            }
        };
        let answer = prober(Stand::Client).flood_withstood(
            ("lan", Flood::MadeUp),
            (&unanswered, &wait),
            SPENT,
        );
        assert!(
            matches!(&answer, Answer::Silent(why)
                if why.starts_with("not asked: no client was leased before the flood: ")),
            "{answer:?}"
        );
    }

    #[test]
    fn a_prober_that_does_not_stand_on_the_network_does_not_flood_it() {
        let runner = |_: &[&str]| -> Result<String, String> { Err("ran".to_owned()) };
        let wait = |_: Duration| {};
        assert_eq!(
            prober(Stand::Client).flood_withstood(("wan", Flood::MadeUp), (&runner, &wait), SPENT),
            Answer::Unasked("not asked: no wire is on wan".to_owned())
        );
        assert_eq!(
            prober(Stand::Not("no card")).flood_withstood(
                ("lan", Flood::MadeUp),
                (&runner, &wait),
                SPENT
            ),
            Answer::Unasked("not asked: lan: no card".to_owned())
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
        };
        assert_eq!(starved(&format!("{flooded}\n")), Ok(flooded));
        assert_eq!(
            starved("25000 3"),
            Err(
                "flood-discoveries said \"25000 3\", which is no count of discoveries, offers \
                 and leases and the milliseconds they took"
                    .to_owned()
            )
        );
        assert!(starved("1 2 3").is_err());
        assert!(starved("1 2 3 4 5").is_err());
        assert!(starved("one 2 3 4").is_err());
    }

    #[test]
    fn a_flood_answered_with_more_offers_than_its_budget_lets_through_is_not_withstood() {
        let address = Ipv4Addr::new(192, 168, 42, 150);
        let seen = |flooded, again, new| Seen {
            flooded,
            again,
            new,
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

    #[test]
    fn a_flood_is_withstood_where_both_clients_are_leased_and_the_leases_stay_within() {
        let address = Ipv4Addr::new(192, 168, 42, 150);
        let within = || {
            Ok(Starved {
                sent: 50_000,
                offers: 64,
                leases: 30,
                lived: Duration::from_secs(12),
            })
        };
        let seen = |flooded, again, new| Seen {
            flooded,
            again,
            new,
        };
        assert!(matches!(
            withstood(seen(within(), Ok(address), Ok(address)), Flood::MadeUp),
            Answer::Measured(_)
        ));
        assert_eq!(
            withstood(
                seen(
                    Ok(Starved {
                        sent: 50_000,
                        offers: 900,
                        leases: 101,
                        lived: Duration::from_secs(12),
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
        // Past the budget, and a new client offered nothing after: the
        // budget is judged first, as the fault that lifts it makes it fail.
        assert!(matches!(
            withstood(
                seen(
                    Ok(Starved {
                        sent: 50_000,
                        offers: 900,
                        leases: 101,
                        lived: Duration::from_secs(12),
                    }),
                    Ok(address),
                    Err(Unleased::Unoffered("no lease".to_owned()))
                ),
                Flood::MadeUp
            ),
            Answer::Failed(why) if why.contains("took 101 leases")
        ));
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
            Answer::Unasked("not asked: no socket".to_owned())
        );
    }

    #[test]
    fn a_client_left_unleased_by_a_flood_fails_as_its_server_answered_it() {
        let address = Ipv4Addr::new(192, 168, 42, 150);
        let within = || {
            Ok(Starved {
                sent: 50_000,
                offers: 64,
                leases: 30,
                lived: Duration::from_secs(12),
            })
        };
        let seen = |flooded, again, new| Seen {
            flooded,
            again,
            new,
        };
        // A client no server answered: no answer; one a server refused: a
        // refusal; one not asked for a reason of the prober's: not asked, no outcome.
        assert_eq!(
            withstood(
                seen(
                    within(),
                    Err(Unleased::Unoffered("no lease".to_owned())),
                    Ok(address)
                ),
                Flood::MadeUp
            ),
            Answer::Silent(
                "a client that held a lease was leased nothing during a flood of 50000 \
                 discoveries: no lease"
                    .to_owned()
            )
        );
        assert_eq!(
            withstood(
                seen(
                    within(),
                    Err(Unleased::Refused("refused".to_owned())),
                    Ok(address)
                ),
                Flood::MadeUp
            ),
            Answer::Refused(
                "a client that held a lease was leased nothing during a flood of 50000 \
                 discoveries: refused"
                    .to_owned()
            )
        );
        assert_eq!(
            withstood(
                seen(
                    within(),
                    Ok(address),
                    Err(Unleased::Unoffered("no lease".to_owned()))
                ),
                Flood::MadeUp
            ),
            Answer::Silent(
                "a new client found no free address after a flood of 50000 discoveries took 30 \
                 leases: no lease"
                    .to_owned()
            )
        );
        assert_eq!(
            withstood(
                seen(
                    within(),
                    Ok(address),
                    Err(Unleased::Unasked("no card".to_owned()))
                ),
                Flood::MadeUp
            ),
            Answer::Unasked(
                "a new client found no free address after a flood of 50000 discoveries took 30 \
                 leases: no card"
                    .to_owned()
            )
        );
    }

    #[test]
    fn an_offer_to_the_flood_is_taken_and_an_acknowledgement_counted() {
        let server = Ipv4Addr::new(10, 30, 0, 1);
        let offered = Ipv4Addr::new(10, 30, 0, 100);
        let mut sent: Vec<Vec<u8>> = Vec::new();
        let (mut offers, mut leases) = (0, 0);
        let mut record = |frame: &[u8]| sent.push(frame.to_vec());
        let answer = |xid: u32, kind, server| Answered {
            xid,
            hardware: flooder([1, 2], xid & 0x00ff_ffff),
            kind,
            address: offered,
            server,
        };
        for each in [
            answer(MARK | 3, Kind::Offer, Some(server)),
            answer(MARK | 3, Kind::Ack, Some(server)),
            answer(3, Kind::Offer, Some(server)),
            answer(MARK | 4, Kind::Offer, None),
            answer(MARK | 4, Kind::Nak, Some(server)),
        ] {
            heard(each, [1, 2], &mut record, (&mut offers, &mut leases));
        }
        assert_eq!((offers, leases), (1, 1));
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
        };
        // Nor one for another run's flood, of another salt.
        let another_run = Answered {
            hardware: flooder([9, 9], 3),
            xid: MARK | 3,
            ..to_the_client(Kind::Offer)
        };
        let mut sent = 0;
        let (mut offers, mut leases) = (0, 0);
        for each in [
            to_the_client(Kind::Offer),
            to_the_client(Kind::Ack),
            to_the_client(Kind::Ack),
            to_the_client(Kind::Ack),
            another_run,
        ] {
            heard(each, [1, 2], &mut |_| sent += 1, (&mut offers, &mut leases));
        }
        assert_eq!((offers, leases, sent), (0, 0, 0));
        assert_eq!(flooded_by(&another_run, [1, 2]), None);
        assert_eq!(flooded_by(&another_run, [9, 9]), Some(3));
    }

    #[test]
    fn the_flood_takes_its_manner_and_says_why_it_could_not_send() {
        let refused = || -> std::io::Result<OwnedFd> {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        };
        for arguments in [
            &[][..],
            &["lan".to_owned()][..],
            &["made-up".to_owned(), "lan".to_owned()][..],
            &["made-up".to_owned()][..],
        ] {
            assert_eq!(
                flood_discoveries(arguments, refused, (&STARVATION, twelve_seconds)),
                ExitCode::FAILURE,
                "{arguments:?}"
            );
        }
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
                sent_from(&frame, CLIENT_HARDWARE),
            ),
            ("double-tagged", Flood::DoubleTagged, tagged(&frame, 0)),
        ] {
            assert_eq!(Flood::read(word), Some(flood));
            assert_eq!(flood.word(), word);
            assert_eq!(flood.sent(&frame), sent, "{word}");
        }
        assert_eq!(Flood::read("made up"), None);
        // The borrowed source is the client's that holds a lease.
        assert_eq!(crate::ingress::hex(CLIENT_HARDWARE), CLIENT);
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
            .connect(
                Port::of_datagrams(&counted)
                    .expect("the flood's address")
                    .address(),
            )
            .expect("connected to the flood");
        // The client's own socket, kept by its thread and by `ending`, holds
        // the port.
        let at = Port::of_datagrams(&client).expect("its address").address();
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
        .expect("a flood");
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
        .expect("a flood");
        let answered = answering.ended();
        drop(socket);
        // The flood's frames answered, and nothing else.
        assert_eq!(
            (came.offers, came.leases, answered),
            (20, 20, 40),
            "{came:?}"
        );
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
        let to = Port::of_datagrams(&socket).expect("its port");
        // A datagram that is no client's message is passed over.
        other.send_to(b"no frame", to.address()).expect("sent");
        other
            .send_to(&discovery([0x02; 6], 1), to.address())
            .expect("sent");
        let until = std::time::Instant::now() + Duration::from_secs(1);
        let card = card_of_a_client(&socket, until).expect("a card");
        assert_eq!(
            std::net::SocketAddr::try_from(card).ok(),
            Port::of_datagrams(&other).ok().as_ref().map(Port::address)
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
                &["made-up".to_owned()],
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
                &["made-up".to_owned()],
                || Ok(OwnedFd::from(silent)),
                (&unseen, twelve_seconds)
            ),
            ExitCode::FAILURE
        );
    }
}
