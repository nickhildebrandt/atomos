// SPDX-License-Identifier: Apache-2.0

//! The client against another implementation's concentrator, over a real
//! card: rp-pppoe's `pppoe-server` and its `pppd`, or accel-ppp, run in a
//! network namespace of a lab guest whose kernel has PPP -- the build
//! VMs' cloud kernel has none (measurement 0134 says how the lab is made).
//! The client needs none of the kernel's PPP: the driver hands it
//! discovery's and the session's frames from two packet sockets, as the
//! reconciler's engine will hand it discovery's, and the kernel's channel
//! the session's.
//!
//! What it measures: from the client's own renewal to IPv4 again, and from
//! the concentrator's Terminate-Request (pppd's `maxconnect`) to IPv4
//! again -- the target is half a second.

// The driver the client tests share; this file needs it alone.
#[path = "common/driver.rs"]
mod driver;

use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use atomos_interface_name::InterfaceName;
use atomos_network_plan::Authentication;
use atomos_network_pppoe::{Client, Event, Fact, Failure, Randomness, Settings, Watch};
use atomos_packet::ethernet::{self, Address};
use atomos_pppoe::ppp::control::{self, code};
use atomos_pppoe::ppp::protocol::LCP;
use atomos_pppoe::ppp::{self, Method};
use atomos_pppoe::session;
use atomos_statistics::Sample;
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::filter::{Filter, Instruction};
use atomos_syscall::net::{AddressFamily, RecvFlags, SocketAddrLink, SocketType, Waiting, eth};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;

use driver::{Driver, Wire};

/// The lab's names for what the test is told.
const LINK: &str = "ATOMOS_PPPOE_LINK";
const ACCOUNT: &str = "ATOMOS_PPPOE_ACCOUNT";
const PASSWORD: &str = "ATOMOS_PPPOE_PASSWORD";
const ENDING: &str = "ATOMOS_PPPOE_ENDING";

/// The rounds of each measurement.
const ROUNDS: usize = 10;

/// The kernel's randomness, as the engine hands it the client: for what is
/// not secret (`atomos-syscall`'s `random`).
struct Kernel;

impl Randomness for Kernel {
    fn fill(&mut self, bytes: &mut [u8]) {
        atomos_syscall_process::random::fill(bytes).expect("the kernel's randomness");
    }
}

/// A card's two packet sockets, discovery's and the session's, bound to
/// it: neither hears what the machine itself sends, as each is bound to
/// its protocol alone.
struct Card {
    discovery: OwnedFd,
    session: OwnedFd,
    index: u32,
    /// When the concentrator's last LCP Terminate-Request came.
    terminated: Option<Instant>,
}

impl Card {
    fn open(name: &str) -> Self {
        let name = InterfaceName::read(name.as_bytes()).expect("a card's name");
        let lookup = atomos_syscall::net::socket(AddressFamily::INET, SocketType::DGRAM, None)
            .expect("a socket to ask by");
        let index = atomos_syscall_process::netdevice::name_to_index(&lookup, &name)
            .expect("the card named");
        // Each made as the engine makes it: hearing nothing until it is
        // bound to the card, its filter -- every frame of its protocol --
        // locked first.
        let everything = Filter::new(&[Instruction::accept()]).expect("a filter");
        let socket = |protocol| {
            atomos_syscall::net::packet_socket(
                SocketType::RAW,
                &SocketAddrLink::new(protocol, index, [0; 6]),
                &everything,
                Waiting::Blocks,
            )
            .expect("a packet socket on the card: the test runs with CAP_NET_RAW")
        };
        let (discovery, session) = (socket(eth::PPP_DISC), socket(eth::PPP_SES));
        Self {
            discovery,
            session,
            index,
            terminated: None,
        }
    }

    fn received(&mut self, discovery: bool) -> Option<Vec<u8>> {
        let socket = if discovery {
            &self.discovery
        } else {
            &self.session
        };
        let mut frame = [0; 2048];
        let length = atomos_syscall::net::recv(socket, &mut frame, RecvFlags::DONTWAIT)
            .ok()?
            .length;
        let frame = frame[..length].to_vec();
        let terminate = ethernet::read(&frame).ok().and_then(|read| {
            let packet = session::read(read.payload).ok()?;
            let ppp = ppp::read(packet.ppp).ok()?;
            let control = control::read(ppp.information).ok()?;
            Some(ppp.protocol == LCP && control.code == code::TERMINATE_REQUEST)
        });
        if terminate == Some(true) {
            self.terminated = Some(Instant::now());
        }
        Some(frame)
    }
}

impl Wire for Card {
    #[expect(
        clippy::disallowed_methods,
        reason = "its test's wire sends a frame on a packet socket to the card the client listens on (ci/raw-datagram-senders.tsv)"
    )]
    fn send(&mut self, frame: &[u8]) {
        let read = ethernet::read(frame).expect("the client's frame");
        let (socket, protocol) = if read.ethertype == ethernet::PPPOE_DISCOVERY {
            (&self.discovery, eth::PPP_DISC)
        } else {
            (&self.session, eth::PPP_SES)
        };
        let to = SocketAddrLink::new(protocol, self.index, read.destination);
        atomos_syscall::net::sendto(socket, frame, &to).expect("sent");
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
    )]
    fn receive(&mut self, within: Duration) -> Option<Vec<u8>> {
        let ready = {
            let mut sockets = [
                PollFd::new(&self.discovery, PollFlags::IN),
                PollFd::new(&self.session, PollFlags::IN),
            ];
            let timeout = Timespec {
                tv_sec: i64::try_from(within.as_secs()).unwrap_or(i64::MAX),
                tv_nsec: i64::from(within.subsec_nanos()),
            };
            atomos_syscall::event::poll(&mut sockets, Some(&timeout)).ok()?;
            sockets.map(|socket| socket.revents().contains(PollFlags::IN))
        };
        match ready {
            [true, _] => self.received(true),
            [false, true] => self.received(false),
            [false, false] => None,
        }
    }
}

/// What the lab names: the variable `name`'s value.
fn told(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} names what the lab set up"))
}

/// A client on the lab's card, driven, started and carrying IPv4.
fn dialled() -> Driver<Card, Kernel> {
    let link = told(LINK);
    let address = std::fs::read_to_string(format!("/sys/class/net/{link}/address"))
        .expect("the card's address");
    let hardware: Address = address
        .trim()
        .split(':')
        .map(|byte| u8::from_str_radix(byte, 16).expect("hexadecimal"))
        .collect::<Vec<_>>()
        .try_into()
        .expect("six bytes");
    let settings = Settings {
        hardware,
        service: Vec::new(),
        concentrator: None,
        preferred: None,
        left_behind: None,
        larger_payload: false,
        account: told(ACCOUNT).into_bytes(),
        password: atomos_secret::bytes(told(PASSWORD).as_bytes()),
        authentication: Authentication::Chap,
        watch: Watch {
            interval: Duration::from_secs(10),
            failures: 3,
        },
    };
    let client = Client::new(settings).expect("a client");
    let mut driver = Driver::new(client, Kernel, hardware, Card::open(&link));
    driver.handle(Event::Start);
    up(&mut driver);
    driver
}

/// Until the session carries IPv4 again.
fn up(driver: &mut Driver<Card, Kernel>) {
    let from = driver.facts.len();
    assert!(
        driver.until(Timeout::Answer.duration(), |facts| facts[from..]
            .iter()
            .any(|fact| matches!(fact, Fact::Ipv4(_)))),
        "no IPv4: {:?}",
        driver.facts
    );
}

/// Least, median and most of `taken`, the median by the one definition
/// of a median ([`Sample::median`]), to the nanosecond.
fn said(taken: &mut [Duration]) -> String {
    taken.sort_unstable();
    let nanoseconds: Vec<i64> = taken
        .iter()
        .map(|time| i64::try_from(time.as_nanos()).expect("nanoseconds within i64"))
        .collect();
    let median = Sample::of_integers(&nanoseconds)
        .expect("a time or more")
        .median_rounded();
    format!(
        "least {:?}, median {:?}, most {:?}",
        taken[0],
        Duration::from_nanos(u64::try_from(median).expect("a time no less than nought")),
        taken[taken.len() - 1]
    )
}

#[test]
#[ignore = "a measurement: run it with --ignored when the client's discovery or negotiation changes, as root in the PPPoE lab guest (measurement 0134)"]
fn against_another_implementation_s_concentrator_a_session_comes_up_and_comes_back_within_half_a_second()
 {
    let mut driver = dialled();
    let authenticated = driver.facts.iter().find_map(|fact| match fact {
        Fact::Authenticated { method, .. } => *method,
        _ => None,
    });
    assert_eq!(authenticated, Some(Method::ChapMd5), "{:?}", driver.facts);
    println!("the first session: {:?}", driver.facts);

    let mut renewed: Vec<Duration> = (0..ROUNDS)
        .map(|_| {
            let began = Instant::now();
            driver.handle(Event::Renew);
            up(&mut driver);
            began.elapsed()
        })
        .collect();
    driver.handle(Event::Stop);
    println!("Renew to IPv4: {}", said(&mut renewed));

    // A concentrator that ends each session itself (pppd's maxconnect),
    // on a fresh client each time: one ended twice within the minute that
    // makes a session stable is dialled again after a backoff.
    if std::env::var_os(ENDING).is_some() {
        let mut ended: Vec<Duration> = (0..ROUNDS)
            .map(|_| {
                let mut driver = dialled();
                driver.wire.terminated = None;
                let from = driver.facts.len();
                assert!(
                    driver.until(Timeout::Answer.duration(), |facts| facts[from..]
                        .iter()
                        .any(|fact| matches!(fact, Fact::Ended { .. }))),
                    "not ended: {:?}",
                    driver.facts
                );
                assert!(driver.facts[from..].iter().any(|fact| matches!(
                    fact,
                    Fact::Ended {
                        failure: Failure::Terminated { .. } | Failure::EndedByConcentrator,
                        redial: Some(Duration::ZERO),
                        ..
                    }
                )));
                up(&mut driver);
                let taken = driver
                    .wire
                    .terminated
                    .expect("a Terminate-Request")
                    .elapsed();
                driver.handle(Event::Stop);
                taken
            })
            .collect();
        println!(
            "the concentrator's Terminate-Request to IPv4: {}",
            said(&mut ended)
        );
        assert!(
            ended[ended.len() - 1] <= Duration::from_millis(500),
            "{ended:?}"
        );
    }
    assert!(
        renewed[renewed.len() - 1] <= Duration::from_millis(500),
        "{renewed:?}"
    );
}
