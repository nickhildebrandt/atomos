// SPDX-License-Identifier: Apache-2.0

//! A `wpa_supplicant` of the tests' own on a card's two sockets ([`Peer`]):
//! a thread holding the far ends of two pairs of `AF_UNIX` datagram
//! sockets -- one for requests and their answers, one for the events,
//! which it sends once that socket asked for them (`ATTACH`) -- and
//! answering as hostap 2.12.2's control interface answers
//! (`ctrl_iface.c`, `ctrl_iface_unix.c`; measurement 0539): `OK`, `FAIL`,
//! `FAIL-BUSY` and `UNKNOWN COMMAND`, a network block's number, `STATUS`'s
//! lines, a BSS's record and its elements alone (`MASK=`), an empty answer
//! for a BSS it does not hold or whose elements do not fit in 4,096 bytes,
//! and `GET_CAPABILITY`'s words.
//!
//! The air it scans is the test's ([`Point`]): each access point's SSID,
//! the AKM suites its RSN element offers, its capabilities and its
//! passphrase. A scan says each BSS it holds first (`CTRL-EVENT-BSS-ADDED`,
//! numbered as the process numbers them, never twice) and its end; a
//! hidden access point is one BSS unnamed, and another named once a scan
//! asks for it. A join it is asked is judged against the air: the block's
//! secret the access point's completes it (`CTRL-EVENT-CONNECTED`); one
//! that is not fails twice as 2.12.2 fails it -- the handshake's
//! disconnection (reason 15) and the network held back for a wrong key
//! (`WRONG_KEY`) for a pre-shared key, the access point's refusal of SAE's
//! confirm (status 15) for SAE. The test orders the rest ([`Order`]): a
//! roam, a disconnection, a request for a secret, an answer of its own
//! choosing, any datagram as an event, the supplicant ended, crashed, or
//! flooded until an event is lost and its socket remade -- after which
//! the test hands the client new sockets ([`Peer::sockets`]). Its card
//! ([`TestCard`]) keeps the addresses it is given, and the card's address
//! at each request is kept with the request.

use std::collections::VecDeque;
use std::os::fd::OwnedFd;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_network_manager::supplicant::Sockets;
use atomos_network_manager::wifi::card::{self, Card, Hardware};
use atomos_network_plan::HardwareAddress;
use atomos_syscall::net::{self, AddressFamily, RecvFlags, SocketType, Waiting};
use atomos_syscall_process::Errno;
use atomos_testkit::peers;
use atomos_testkit::timeout::Timeout;

/// How long anything of the supplicant's is waited for.
pub(crate) const PATIENCE: Duration = Timeout::Answer.duration();

/// How long the simulated supplicant waits for a request before it looks
/// at its orders and at its events' socket again: its turn, not a bound.
const TURN: Duration = Duration::from_millis(10);

/// The most elements `wpa_supplicant` answers a BSS with: `ie=`, two digits
/// a byte and the newline within its 4,096 bytes.
pub(crate) const MOST_ELEMENTS: usize = 2045;

/// The most events sent into a full queue before the test gives up on
/// filling it: far past any socket's buffer.
const FLOOD: u32 = 1 << 16;

/// An access point in the air.
#[derive(Debug, Clone)]
pub(crate) struct Point {
    /// Its number: its BSSID's last byte.
    pub(crate) n: u8,
    /// Its SSID.
    pub(crate) ssid: Vec<u8>,
    /// The AKM suites its RSN element offers, by IEEE's numbers: none for
    /// an open network.
    pub(crate) akms: Vec<u8>,
    /// Its RSN capabilities.
    pub(crate) capabilities: u16,
    /// Its passphrase.
    pub(crate) passphrase: Option<String>,
    /// Whether it hides its SSID: named only to a scan that asks for it.
    pub(crate) hidden: bool,
    /// How many vendor elements of 257 bytes it announces besides: eight
    /// pass what an answer holds.
    pub(crate) vendor_elements: usize,
}

impl Point {
    /// An access point of `ssid` offering `akms`, proved by `passphrase`.
    pub(crate) fn new(n: u8, ssid: &str, akms: &[u8], passphrase: Option<&str>) -> Self {
        Self {
            n,
            ssid: ssid.as_bytes().to_vec(),
            akms: akms.to_vec(),
            capabilities: if akms == [8] { 0xc0 } else { 0x80 },
            passphrase: passphrase.map(str::to_owned),
            hidden: false,
            vendor_elements: 0,
        }
    }

    /// Its BSSID.
    pub(crate) const fn bssid(&self) -> [u8; 6] {
        bssid(self.n)
    }

    /// Its information elements, its SSID's as `named`.
    pub(crate) fn elements(&self, named: bool) -> Vec<u8> {
        let ssid = if named { self.ssid.clone() } else { Vec::new() };
        let mut elements = vec![0, u8::try_from(ssid.len()).expect("an SSID")];
        elements.extend(ssid);
        if !self.akms.is_empty() {
            let mut body = vec![1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4];
            body.extend(
                u16::try_from(self.akms.len())
                    .expect("a count")
                    .to_le_bytes(),
            );
            for akm in &self.akms {
                body.extend([0x00, 0x0f, 0xac, *akm]);
            }
            body.extend(self.capabilities.to_le_bytes());
            elements.extend([48, u8::try_from(body.len()).expect("a length")]);
            elements.extend(body);
            elements.extend([244, 1, 0x20]);
        }
        for _ in 0..self.vendor_elements {
            // A vendor element of an organisation's own type, which the
            // reader passes over.
            elements.extend([221, 255, 0x00, 0x10, 0x18, 0x02]);
            elements.extend([0; 251]);
        }
        elements
    }
}

/// The BSSID of the access point numbered `n`.
pub(crate) const fn bssid(n: u8) -> [u8; 6] {
    [2, 0, 0, 0, 0, n]
}

/// The frequency of the access point numbered `n`, in MHz.
pub(crate) fn frequency(n: u8) -> u32 {
    2412 + 5 * u32::from(n)
}

/// A BSSID as `wpa_supplicant` writes it (`MACSTR`).
fn written(bssid: [u8; 6]) -> String {
    HardwareAddress::from(bssid).to_string()
}

/// What the test orders the simulated supplicant.
#[derive(Debug)]
pub(crate) enum Order {
    /// Roam to the access point of this number: held -- unsaid, where it
    /// was not -- and joined (`CTRL-EVENT-CONNECTED`).
    Roam(u8),
    /// Disconnected, by the access point's deauthentication (reason 3).
    Drop,
    /// An access point come into the air, of which nothing is said until
    /// a scan finds it.
    Appear(Box<Point>),
    /// Every BSS of the access point of this number forgotten
    /// (`CTRL-EVENT-BSS-REMOVED`).
    Remove(u8),
    /// The network joined asks for a secret (`CTRL-REQ-PSK_PASSPHRASE`).
    Request,
    /// Scans refused as one already running, or taken again.
    Busy(bool),
    /// The next request, where the next of these orders' requests begins
    /// with `asked`, answered `with` -- or not at all, for `None`.
    Answer {
        /// How the request begins.
        asked: &'static str,
        /// The answer.
        with: Option<Vec<u8>>,
    },
    /// This datagram sent as an event.
    Event(Vec<u8>),
    /// A scan of the air made with nobody told: what another client asked
    /// before the driver came.
    Scanned,
    /// The supplicant ends (`CTRL-EVENT-TERMINATING`), and everything it
    /// held with it.
    Terminate,
    /// The supplicant gone without a word, and everything it held with it.
    Crash,
    /// Events sent until the client's queue takes no more, and the socket
    /// remade as 2.12.2 remakes it (`wpas_ctrl_iface_reinit`): the client's
    /// sockets connected to nothing, the process and all it holds alive.
    Flood,
    /// The socket remade without a word, as 2.12.2 remakes it: the
    /// client's sockets connected to a socket gone, the process and all it
    /// holds alive.
    Remake,
    /// A scan that finds access points of this count, each of no network
    /// and announcing more than an answer holds, in place of the earlier
    /// crowd: those said removed, these added, and the scan's results said.
    Crowd(u16),
    /// The supplicant's ends of the card's new sockets.
    Ends(Ends),
}

/// The supplicant's ends of a card's two sockets.
#[derive(Debug)]
pub(crate) struct Ends {
    requests: OwnedFd,
    events: OwnedFd,
}

/// What the simulated supplicant was asked: each request's text, and the
/// card's address when it came.
#[derive(Debug, Default)]
pub(crate) struct Asked {
    /// The requests, in order.
    pub(crate) requests: Vec<String>,
    /// The card's address at each request, in the same order.
    pub(crate) addresses: Vec<Option<[u8; 6]>>,
    /// How many events a full queue refused.
    pub(crate) lost: usize,
}

impl Asked {
    /// The requests of `command`, in order.
    pub(crate) fn of(&self, command: &str) -> Vec<String> {
        self.requests
            .iter()
            .filter(|request| first_word(request) == command)
            .cloned()
            .collect()
    }

    /// The card's address at each request of `command`, in order.
    pub(crate) fn from(&self, command: &str) -> Vec<Option<[u8; 6]>> {
        self.requests
            .iter()
            .zip(&self.addresses)
            .filter(|(request, _)| first_word(request) == command)
            .map(|(_, address)| *address)
            .collect()
    }
}

/// A request's command: its first word.
fn first_word(request: &str) -> &str {
    request.split(' ').next().unwrap_or_default()
}

/// A card of the tests' own: its addresses, each address it was given, and
/// its link taken down and up for one, which the test tells the driver as
/// the reconciler would.
#[derive(Debug, Clone)]
pub(crate) struct TestCard {
    /// Its addresses now.
    pub(crate) hardware: Arc<Mutex<Hardware>>,
    /// The addresses it was given, in order.
    pub(crate) given: Arc<Mutex<Vec<[u8; 6]>>>,
    /// How many new addresses it refuses yet, as a driver may.
    pub(crate) refusing: Arc<Mutex<u32>>,
    /// How often its link went down and up, not yet told the driver.
    cycles: Arc<Mutex<u32>>,
}

impl TestCard {
    /// A card of permanent address `permanent`, which has it as its address
    /// too.
    pub(crate) fn new(permanent: Option<[u8; 6]>) -> Self {
        Self {
            hardware: Arc::new(Mutex::new(hardware(permanent))),
            given: Arc::new(Mutex::new(Vec::new())),
            refusing: Arc::new(Mutex::new(0)),
            cycles: Arc::new(Mutex::new(0)),
        }
    }

    /// From now on, the next `times` new addresses refused.
    pub(crate) fn refuse(&self, times: u32) {
        *self.refusing.lock().expect("the card") = times;
    }

    /// How often its link went down and up since this was last asked.
    pub(crate) fn cycled(&self) -> u32 {
        std::mem::take(&mut *self.cycles.lock().expect("the card"))
    }

    /// Its link up or down, as a radio switched sets it.
    pub(crate) fn switched(&self, on: bool) {
        self.hardware.lock().expect("the card").up = on;
    }
}

/// A card's addresses: `permanent` its own and its address now, its link
/// up.
const fn hardware(permanent: Option<[u8; 6]>) -> Hardware {
    Hardware {
        index: 3,
        address: permanent,
        permanent,
        up: true,
    }
}

/// The permanent address of the tests' cards.
pub(crate) const PERMANENT: [u8; 6] = [0x00, 0x1b, 0x21, 0x0a, 0x0b, 0x0c];

impl Card for TestCard {
    fn hardware(&mut self) -> Result<Hardware, card::Error> {
        Ok(*self.hardware.lock().expect("the card"))
    }

    fn readdress(&mut self, hardware: &Hardware, address: [u8; 6]) -> Result<(), card::Error> {
        let mut refusing = self.refusing.lock().expect("the card");
        if *refusing > 0 {
            *refusing -= 1;
            return Err(card::Error::Absent {
                card: format!("of index {}", hardware.index),
            });
        }
        drop(refusing);
        self.hardware.lock().expect("the card").address = Some(address);
        self.given.lock().expect("the card").push(address);
        if hardware.up {
            *self.cycles.lock().expect("the card") += 1;
        }
        Ok(())
    }
}

/// The simulated supplicant, running.
pub(crate) struct Peer {
    orders: Sender<(Order, Sender<()>)>,
    /// What it was asked.
    pub(crate) asked: Arc<Mutex<Asked>>,
    /// Its card's addresses, shared with the card.
    hardware: Arc<Mutex<Hardware>>,
    thread: Option<JoinHandle<()>>,
}

impl Peer {
    /// A supplicant with `air` around it, holding no socket yet.
    pub(crate) fn start(air: Vec<Point>) -> Self {
        let (orders, received) = mpsc::channel();
        let asked = Arc::new(Mutex::new(Asked::default()));
        let hardware = Arc::new(Mutex::new(hardware(Some(PERMANENT))));
        let world = World {
            ends: None,
            attached: false,
            outbox: VecDeque::new(),
            later: VecDeque::new(),
            air,
            held: Vec::new(),
            next_bss: 0,
            networks: Vec::new(),
            joined: None,
            dropped: None,
            busy: false,
            answers: VecDeque::new(),
            crowded: 0,
            asked: Arc::clone(&asked),
            hardware: Arc::clone(&hardware),
        };
        let thread = std::thread::spawn(move || world.serve(&received));
        Self {
            orders,
            asked,
            hardware,
            thread: Some(thread),
        }
    }

    /// The card's two sockets to it, made anew: the reconciler's to make,
    /// here the test's. Whatever sockets it held before are closed.
    pub(crate) fn sockets(&self) -> Sockets {
        let (requests, far_requests) = pair();
        let (events, far_events) = pair();
        self.order(Order::Ends(Ends {
            requests: far_requests,
            events: far_events,
        }));
        Sockets { requests, events }
    }

    /// Its card, of permanent address `permanent`, which has it as its
    /// address too: its address at each request kept.
    pub(crate) fn card(&self, permanent: Option<[u8; 6]>) -> TestCard {
        *self.hardware.lock().expect("the card") = hardware(permanent);
        TestCard {
            hardware: Arc::clone(&self.hardware),
            ..TestCard::new(permanent)
        }
    }

    /// `order` carried out, once this returns.
    pub(crate) fn order(&self, order: Order) {
        let (done, carried_out) = mpsc::channel();
        self.orders
            .send((order, done))
            .expect("the supplicant runs");
        carried_out
            .recv_timeout(PATIENCE)
            .expect("the supplicant carries out its order");
    }

    /// The requests of `command` it was asked, whole.
    pub(crate) fn asked_of(&self, command: &str) -> Vec<String> {
        self.asked.lock().expect("the record").of(command)
    }

    /// The card's address at each request of `command`.
    pub(crate) fn asked_from(&self, command: &str) -> Vec<Option<[u8; 6]>> {
        self.asked.lock().expect("the record").from(command)
    }

    /// Every request it was asked, whole, in order.
    pub(crate) fn requests(&self) -> Vec<String> {
        self.asked.lock().expect("the record").requests.clone()
    }

    /// The command of each request it was asked, in order.
    pub(crate) fn commands(&self) -> Vec<String> {
        self.requests()
            .iter()
            .map(|request| first_word(request).to_owned())
            .collect()
    }

    /// How many events a full queue refused.
    pub(crate) fn lost(&self) -> usize {
        self.asked.lock().expect("the record").lost
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let (closed, _) = mpsc::channel();
        drop(std::mem::replace(&mut self.orders, closed));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A pair of connected datagram sockets, neither of whose calls waits.
fn pair() -> (OwnedFd, OwnedFd) {
    net::socketpair_waiting(
        AddressFamily::UNIX,
        SocketType::DGRAM,
        None,
        Waiting::Returns,
    )
    .expect("a pair of sockets")
}

/// A BSS the supplicant holds.
#[derive(Debug, Clone, Copy)]
struct Bss {
    /// Its number, the process's.
    id: u32,
    /// The access point's.
    n: u8,
    /// Whether its elements name its SSID: a hidden access point's beacon
    /// does not, its answer to a probe that asked for it does.
    named: bool,
    /// Its place in a crowd of access points of no network, each
    /// announcing more than an answer holds ([`Order::Crowd`]).
    crowd: Option<u16>,
}

/// The BSSID of the access point at `place` of a crowd.
fn crowded(place: u16) -> [u8; 6] {
    let [high, low] = place.to_be_bytes();
    [2, 0, 0, 1, high, low]
}

/// The network block joined.
#[derive(Debug, Clone, Copy)]
struct Joined {
    /// The access point's number.
    n: u8,
    /// The block's number.
    id: u32,
    /// How it authenticated, as `STATUS` says it.
    management: &'static str,
}

/// The supplicant's state.
struct World {
    ends: Option<Ends>,
    /// Whether the events' socket asked for them.
    attached: bool,
    /// Events said and not yet sent.
    outbox: VecDeque<Vec<u8>>,
    /// Events said a turn after they happened: a scan's findings.
    later: VecDeque<Vec<u8>>,
    air: Vec<Point>,
    /// The BSSs it holds, by their numbers' order.
    held: Vec<Bss>,
    next_bss: u32,
    /// The network blocks, by their numbers: each field set and its value.
    networks: Vec<Vec<(String, String)>>,
    joined: Option<Joined>,
    /// The join a disconnection ended, which a roam takes up again.
    dropped: Option<Joined>,
    busy: bool,
    answers: VecDeque<(&'static str, Option<Vec<u8>>)>,
    /// How many access points every crowd held: the next one's first
    /// place.
    crowded: u16,
    asked: Arc<Mutex<Asked>>,
    hardware: Arc<Mutex<Hardware>>,
}

impl World {
    /// Requests answered and orders carried out until the test lets go of
    /// it.
    fn serve(mut self, orders: &Receiver<(Order, Sender<()>)>) {
        loop {
            loop {
                match orders.try_recv() {
                    Ok((order, done)) => {
                        self.carry_out(order);
                        self.flush();
                        let _ = done.send(());
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return,
                }
            }
            self.flush();
            let Some(ends) = &self.ends else {
                if !self.ordered(orders) {
                    return;
                }
                continue;
            };
            let readable = [
                peers::readable_now(&ends.requests),
                peers::readable_now(&ends.events),
            ];
            if readable == [false, false] {
                // The next request waited for, a turn at most: the events'
                // socket asks only once, and its orders are looked at then.
                let _ = peers::readable_within(&ends.requests, TURN);
                let found: Vec<Vec<u8>> = self.later.drain(..).collect();
                self.outbox.extend(found);
                continue;
            }
            for (on_events, readable) in [false, true].into_iter().zip(readable) {
                if readable {
                    self.take(on_events);
                }
            }
        }
    }

    /// The next order waited for, a turn at most, and carried out: whether
    /// the test still holds the supplicant.
    fn ordered(&mut self, orders: &Receiver<(Order, Sender<()>)>) -> bool {
        match orders.recv_timeout(TURN) {
            Ok((order, done)) => {
                self.carry_out(order);
                self.flush();
                let _ = done.send(());
                true
            }
            Err(RecvTimeoutError::Timeout) => true,
            Err(RecvTimeoutError::Disconnected) => false,
        }
    }

    /// The datagram on the requests' socket, or the events', answered there.
    fn take(&mut self, on_events: bool) {
        let Some(ends) = &self.ends else {
            return;
        };
        let socket = if on_events {
            &ends.events
        } else {
            &ends.requests
        };
        let mut buffer = vec![0_u8; 8193];
        let Ok((length, _)) = net::recv(socket, &mut buffer, RecvFlags::DONTWAIT) else {
            return;
        };
        buffer.truncate(length);
        let answer = self.answer(&buffer, on_events);
        // What the request made the supplicant say is sent before its
        // answer, so that a test reads it once the request returns.
        self.flush();
        if let Some(answer) = answer
            && let Some(ends) = &self.ends
        {
            let socket = if on_events {
                &ends.events
            } else {
                &ends.requests
            };
            let _ = net::send(socket, &answer);
        }
    }

    /// `datagram` recorded and answered: as the test ordered, or as
    /// `wpa_supplicant` answers it. `None` for no answer.
    fn answer(&mut self, datagram: &[u8], on_events: bool) -> Option<Vec<u8>> {
        let text = String::from_utf8_lossy(datagram).into_owned();
        let address = self.hardware.lock().expect("the card").address;
        let mut asked = self.asked.lock().expect("the record");
        asked.requests.push(text.clone());
        asked.addresses.push(address);
        drop(asked);
        if self
            .answers
            .front()
            .is_some_and(|(asked, _)| text.starts_with(asked))
        {
            return self.answers.pop_front().and_then(|(_, with)| with);
        }
        Some(self.answered(&text, on_events))
    }

    /// `text` answered as `wpa_supplicant` answers it.
    fn answered(&mut self, text: &str, on_events: bool) -> Vec<u8> {
        let (command, rest) = text.split_once(' ').unwrap_or((text, ""));
        match command {
            "ATTACH" => {
                self.attached |= on_events;
                ok()
            }
            "STATUS" => self.status().into_bytes(),
            "SET" | "BSS_EXPIRE_AGE" | "BSS_EXPIRE_COUNT" | "MAC_RAND_SCAN" => ok(),
            "SCAN" if self.busy => b"FAIL-BUSY\n".to_vec(),
            "SCAN" => {
                self.scan(rest);
                ok()
            }
            "REMOVE_NETWORK" if rest == "all" => {
                self.networks.clear();
                self.dropped = None;
                if let Some(joined) = self.joined.take() {
                    self.say(&format!(
                        "CTRL-EVENT-DISCONNECTED bssid={} reason=3 locally_generated=1",
                        written(bssid(joined.n))
                    ));
                }
                ok()
            }
            "ADD_NETWORK" => {
                self.networks.push(Vec::new());
                format!("{}\n", self.networks.len() - 1).into_bytes()
            }
            "SET_NETWORK" => {
                let mut words = rest.splitn(3, ' ');
                let (Some(id), Some(field), Some(value)) =
                    (words.next(), words.next(), words.next())
                else {
                    return fail();
                };
                let Some(block) = id
                    .parse::<usize>()
                    .ok()
                    .and_then(|id| self.networks.get_mut(id))
                else {
                    return fail();
                };
                block.push((field.to_owned(), value.to_owned()));
                ok()
            }
            "SELECT_NETWORK" => match rest.parse::<usize>() {
                Ok(id) if id < self.networks.len() => {
                    self.associate(id);
                    ok()
                }
                _ => fail(),
            },
            "BSS" => self.bss(rest),
            "GET_CAPABILITY" => capability(rest),
            _ => b"UNKNOWN COMMAND\n".to_vec(),
        }
    }

    /// `STATUS`'s lines: the join, or the state of none.
    fn status(&self) -> String {
        let hardware = *self.hardware.lock().expect("the card");
        let address = hardware.address.map_or_default(written);
        let Some(joined) = self.joined else {
            let state = if hardware.up {
                "DISCONNECTED"
            } else {
                "INTERFACE_DISABLED"
            };
            return format!("wpa_state={state}\naddress={address}\n");
        };
        let ssid = self
            .point(joined.n)
            .map_or_default(|point| String::from_utf8_lossy(&point.ssid).into_owned());
        let hashing = if joined.management == "SAE" {
            "sae_h2e=1\n"
        } else {
            ""
        };
        format!(
            "bssid={}\nfreq={}\nssid={ssid}\nid={}\nmode=station\npairwise_cipher=CCMP\n\
             group_cipher=CCMP\nkey_mgmt={}\nwpa_state=COMPLETED\naddress={address}\n{hashing}",
            written(bssid(joined.n)),
            frequency(joined.n),
            joined.id,
            joined.management,
        )
    }

    /// A scan of the air, the SSIDs `rest` names asked by name: said to
    /// start at once, and each BSS held first and the scan's end said a
    /// turn later, as a scan takes its time.
    fn scan(&mut self, rest: &str) {
        let words: Vec<&str> = rest.split(' ').collect();
        let asked: Vec<Vec<u8>> = words
            .windows(2)
            .filter(|pair| pair[0] == "ssid")
            .filter_map(|pair| atomos_hexadecimal::decode::<Vec<u8>>(pair[1]).ok())
            .collect();
        self.say("CTRL-EVENT-SCAN-STARTED ");
        let started = self.outbox.len();
        for point in self.air.clone() {
            self.hold(point.n, !point.hidden, true);
            if point.hidden && asked.contains(&point.ssid) {
                self.hold(point.n, true, true);
            }
        }
        self.say("CTRL-EVENT-SCAN-RESULTS ");
        let found: Vec<Vec<u8>> = self.outbox.drain(started..).collect();
        self.later.extend(found);
    }

    /// The BSS of the access point `n`, named as `named`, held where it is
    /// not yet, and said where `said`.
    fn hold(&mut self, n: u8, named: bool, said: bool) {
        if self.held.iter().any(|bss| bss.n == n && bss.named == named) {
            return;
        }
        let id = self.next_bss;
        self.next_bss += 1;
        self.held.push(Bss {
            id,
            n,
            named,
            crowd: None,
        });
        if said {
            self.say(&format!("CTRL-EVENT-BSS-ADDED {id} {}", written(bssid(n))));
        }
    }

    /// A `BSS` request answered: the record or the elements of the BSS it
    /// names, or nothing for one not held.
    fn bss(&self, rest: &str) -> Vec<u8> {
        let (which, mask) = rest.split_once(" MASK=").unwrap_or((rest, ""));
        let found = if which == "FIRST" {
            self.held.first()
        } else if let Some(after) = which
            .strip_prefix("NEXT-")
            .and_then(|id| id.parse::<u32>().ok())
        {
            self.held.iter().find(|bss| bss.id > after)
        } else {
            which
                .strip_prefix("ID-")
                .and_then(|id| id.parse::<u32>().ok())
                .and_then(|id| self.held.iter().find(|bss| bss.id == id))
        };
        let Some(bss) = found else {
            return Vec::new();
        };
        if let Some(place) = bss.crowd {
            return match mask {
                "97" => format!(
                    "id={}\nbssid={}\nfreq=2412\ncapabilities=0x0011\nlevel=-90\n",
                    bss.id,
                    written(crowded(place)),
                )
                .into_bytes(),
                _ => Vec::new(),
            };
        }
        let Some(point) = self.point(bss.n) else {
            return Vec::new();
        };
        match mask {
            "97" => {
                let privacy = if point.akms.is_empty() { 0 } else { 0x10 };
                format!(
                    "id={}\nbssid={}\nfreq={}\ncapabilities=0x{:04x}\nlevel={}\n",
                    bss.id,
                    written(point.bssid()),
                    frequency(point.n),
                    0x01 | privacy,
                    -40 - i32::from(point.n),
                )
                .into_bytes()
            }
            "400" => {
                let elements = point.elements(bss.named);
                if elements.len() > MOST_ELEMENTS {
                    return Vec::new();
                }
                format!("ie={}\n", atomos_hexadecimal::encode(&elements)).into_bytes()
            }
            _ => fail(),
        }
    }

    /// The block numbered `id` joined as `wpa_supplicant` joins it,
    /// against the air.
    fn associate(&mut self, id: usize) {
        let block = &self.networks[id];
        let field = |name: &str| {
            block
                .iter()
                .rev()
                .find(|(field, _)| field == name)
                .map(|(_, value)| value.clone())
        };
        let ssid: Vec<u8> = field("ssid")
            .and_then(|hex| atomos_hexadecimal::decode::<Vec<u8>>(hex).ok())
            .unwrap_or_default();
        let management = field("key_mgmt").unwrap_or_default();
        let secret = field("sae_password")
            .or_else(|| field("psk"))
            .map(|quoted| {
                quoted
                    .strip_prefix('"')
                    .and_then(|quoted| quoted.strip_suffix('"'))
                    .unwrap_or_default()
                    .to_owned()
            });
        let Some(point) = self
            .held
            .iter()
            .filter(|bss| bss.named)
            .filter_map(|bss| self.point(bss.n))
            .filter(|point| point.ssid == ssid)
            .min_by_key(|point| point.n)
            .cloned()
        else {
            return;
        };
        let words: Vec<&str> = management.split(' ').collect();
        let sae = words.iter().any(|word| word.ends_with("SAE")) && point.akms.contains(&8);
        let mode = if sae {
            "SAE"
        } else if words.contains(&"WPA-PSK") && point.akms.contains(&2) {
            "WPA2-PSK"
        } else if words.contains(&"OWE") {
            "OWE"
        } else {
            "NONE"
        };
        let id = u32::try_from(id).expect("a block's number");
        let access_point = written(point.bssid());
        self.say(&format!(
            "Trying to associate with {access_point} (SSID='{}' freq={} MHz)",
            String::from_utf8_lossy(&ssid),
            frequency(point.n),
        ));
        if point.passphrase == secret {
            self.say(&format!("Associated with {access_point}"));
            self.say(&format!(
                "CTRL-EVENT-CONNECTED - Connection to {access_point} completed [id={id} id_str=]"
            ));
            self.joined = Some(Joined {
                n: point.n,
                id,
                management: mode,
            });
            return;
        }
        for failures in 1..=2 {
            if sae {
                self.say(&format!(
                    "CTRL-EVENT-AUTH-REJECT {access_point} auth_type=3 auth_transaction=2 \
                     status_code=15"
                ));
            } else {
                self.say(&format!(
                    "CTRL-EVENT-DISCONNECTED bssid={access_point} reason=15"
                ));
                self.say(&format!(
                    "CTRL-EVENT-SSID-TEMP-DISABLED id={id} ssid=\"{}\" auth_failures={failures} \
                     duration=10 reason=WRONG_KEY",
                    String::from_utf8_lossy(&ssid),
                ));
            }
        }
    }

    /// The access point numbered `n`, where it is in the air.
    fn point(&self, n: u8) -> Option<&Point> {
        self.air.iter().find(|point| point.n == n)
    }

    fn carry_out(&mut self, order: Order) {
        match order {
            Order::Ends(ends) => {
                self.ends = Some(ends);
                self.attached = false;
                self.outbox.clear();
                self.later.clear();
            }
            Order::Roam(n) => {
                if self.point(n).is_some() {
                    self.hold(n, true, false);
                }
                let (id, management) = self
                    .joined
                    .take()
                    .or_else(|| self.dropped.take())
                    .map_or((0, "SAE"), |joined| (joined.id, joined.management));
                self.say(&format!(
                    "CTRL-EVENT-CONNECTED - Connection to {} completed [id={id} id_str=]",
                    written(bssid(n))
                ));
                self.joined = Some(Joined { n, id, management });
            }
            Order::Drop => {
                if let Some(joined) = self.joined.take() {
                    self.say(&format!(
                        "CTRL-EVENT-DISCONNECTED bssid={} reason=3",
                        written(bssid(joined.n))
                    ));
                    self.dropped = Some(joined);
                }
            }
            Order::Appear(point) => self.air.push(*point),
            Order::Remove(n) => {
                let gone: Vec<Bss> = self.held.iter().filter(|bss| bss.n == n).copied().collect();
                self.held.retain(|bss| bss.n != n);
                for bss in gone {
                    self.say(&format!(
                        "CTRL-EVENT-BSS-REMOVED {} {}",
                        bss.id,
                        written(bssid(n))
                    ));
                }
            }
            Order::Request => {
                let id = self.joined.map_or(0, |joined| joined.id);
                self.say(&format!(
                    "CTRL-REQ-PSK_PASSPHRASE-{id}:PSK password needed for SSID home"
                ));
            }
            Order::Busy(busy) => self.busy = busy,
            Order::Answer { asked, with } => self.answers.push_back((asked, with)),
            Order::Event(datagram) => self.outbox.push_back(datagram),
            Order::Scanned => self.scan(""),
            Order::Terminate => {
                self.say("CTRL-EVENT-TERMINATING ");
                self.flush();
                self.forget();
            }
            Order::Crash => self.forget(),
            Order::Flood => self.flood(),
            Order::Remake => {
                self.ends = None;
                self.attached = false;
            }
            Order::Crowd(count) => {
                let gone: Vec<(u32, u16)> = self
                    .held
                    .iter()
                    .filter_map(|bss| bss.crowd.map(|place| (bss.id, place)))
                    .collect();
                self.held.retain(|bss| bss.crowd.is_none());
                for (id, place) in gone {
                    self.say(&format!(
                        "CTRL-EVENT-BSS-REMOVED {id} {}",
                        written(crowded(place))
                    ));
                }
                for place in self.crowded..self.crowded + count {
                    let id = self.next_bss;
                    self.next_bss += 1;
                    self.held.push(Bss {
                        id,
                        n: 0,
                        named: false,
                        crowd: Some(place),
                    });
                    self.say(&format!(
                        "CTRL-EVENT-BSS-ADDED {id} {}",
                        written(crowded(place))
                    ));
                }
                self.crowded += count;
                self.say("CTRL-EVENT-SCAN-RESULTS ");
            }
        }
    }

    /// Events sent until the client's queue takes no more -- the one it
    /// refuses lost -- and the socket remade: the client's sockets
    /// connected to a socket gone.
    fn flood(&mut self) {
        self.flush();
        let Some(ends) = self.ends.take() else {
            return;
        };
        for id in 1000..1000 + FLOOD {
            let [.., last] = id.to_be_bytes();
            let event = format!(
                "<3>CTRL-EVENT-BSS-ADDED {id} {}",
                written([2, 0, 0, 0, 1, last])
            );
            match net::send(&ends.events, event.as_bytes()) {
                Ok(_) => {}
                Err(errno) if errno == Errno::AGAIN => {
                    self.asked.lock().expect("the record").lost += 1;
                    self.attached = false;
                    return;
                }
                Err(errno) => panic!("an event refused otherwise: {errno:?}"),
            }
        }
        panic!("the client's queue never filled");
    }

    /// The process gone, and everything it held with it: a new one numbers
    /// its BSSs from the start.
    fn forget(&mut self) {
        self.ends = None;
        self.attached = false;
        self.outbox.clear();
        self.later.clear();
        self.held.clear();
        self.next_bss = 0;
        self.networks.clear();
        self.joined = None;
        self.dropped = None;
    }

    /// `text` said as an event, at `MSG_INFO`'s level.
    fn say(&mut self, text: &str) {
        self.outbox.push_back(format!("<3>{text}").into_bytes());
    }

    /// The events said sent, as far as the client's queue takes them: the
    /// rest at the next turn. Nothing is sent to a socket that did not ask.
    fn flush(&mut self) {
        let (Some(ends), true) = (&self.ends, self.attached) else {
            self.outbox.clear();
            self.later.clear();
            return;
        };
        while let Some(event) = self.outbox.front() {
            if net::send(&ends.events, event).is_err() {
                return;
            }
            self.outbox.pop_front();
        }
    }
}

/// `OK`.
fn ok() -> Vec<u8> {
    b"OK\n".to_vec()
}

/// `FAIL`.
fn fail() -> Vec<u8> {
    b"FAIL\n".to_vec()
}

/// `GET_CAPABILITY`'s answer of `field`, as the supplicant of a mac80211
/// card without beacon protection gives it (`ctrl_iface.c`): words, or
/// `supported` and `not supported`, with no newline.
fn capability(field: &str) -> Vec<u8> {
    match field {
        "key_mgmt" => b"NONE IEEE8021X WPA-EAP WPA-PSK SAE FT-SAE OWE".to_vec(),
        "sae" => b"H2E PK".to_vec(),
        "ocv" => b"supported".to_vec(),
        "beacon_prot" => b"not supported".to_vec(),
        _ => fail(),
    }
}
