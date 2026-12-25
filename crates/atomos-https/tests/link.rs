// SPDX-License-Identifier: Apache-2.0

//! HTTP over the links of IPP over USB (decision 0305, roadmap M22.95;
//! SC-7, SC-8, SC-16), against the IPP-over-USB simulator of
//! `atomos_testkit::ippusb`: a request a free link, a response abandoned
//! read to its end or its link reset before the link carries another, the
//! `Connection` header the device needs, a device gone said as gone.

use std::io::Read as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_https::framing::Unended;
use atomos_https::{
    Client, Configuration, DRAINED_WITHIN, Error, Link, Links, MADE_READY_WITHIN, Step, Timeouts,
    Unframed,
};
use atomos_testkit::escl::{Device, Faults, Scanner};
use atomos_testkit::ippusb::{self, Bus, Interface, PACKET, UsbFaults};
use atomos_testkit::timeout::Timeout;
use atomos_usb::ippusb::channel::Channel;

/// A simulated interface as the client's link, through a channel of whole
/// packets as the scan service makes one.
struct Simulated(Channel<Interface>);

impl Link for Simulated {
    fn send(&mut self, bytes: &[u8], deadline: Option<Instant>) -> std::io::Result<()> {
        self.0.send(bytes, deadline)
    }

    fn receive(&mut self, buffer: &mut [u8], deadline: Option<Instant>) -> std::io::Result<usize> {
        self.0.receive(buffer, deadline)
    }

    fn reset(&mut self, deadline: Option<Instant>) -> std::io::Result<()> {
        self.0.reset(deadline)
    }
}

/// `device` on two interfaces with `faults` and `usb`, and a client over
/// them carrying `connection`.
fn standing(
    device: Device,
    faults: Faults,
    usb: UsbFaults,
    connection: Option<&'static str>,
) -> (Scanner, Arc<Bus>, Client) {
    standing_on(2, device, faults, usb, connection)
}

/// [`standing`], on `count` interfaces.
fn standing_on(
    count: usize,
    device: Device,
    faults: Faults,
    usb: UsbFaults,
    connection: Option<&'static str>,
) -> (Scanner, Arc<Bus>, Client) {
    let (scanner, bus, interfaces) = ippusb::start(device, faults, count, usb);
    let links: Vec<Box<dyn Link>> = interfaces
        .into_iter()
        .map(|interface| {
            Box::new(Simulated(Channel::new(
                interface,
                u16::try_from(PACKET).expect("a packet"),
            ))) as Box<dyn Link>
        })
        .collect();
    let client = Client::over(configuration(), Links::new(links, connection));
    (scanner, bus, client)
}

/// What the tests' clients are configured with: every status an answer, and
/// an answer's patience.
fn configuration() -> Configuration {
    Configuration {
        status_as_error: false,
        timeouts: Timeouts {
            whole: Some(Timeout::Answer.duration()),
            ..Timeouts::default()
        },
        ..Configuration::default()
    }
}

const CAPABILITIES: &str = "http://localhost/eSCL/ScannerCapabilities";

fn capabilities(client: &Client) -> Vec<u8> {
    let mut response = client.get(CAPABILITIES).call().expect("answered");
    assert_eq!(response.status(), 200);
    response.body(u64::MAX).expect("read")
}

/// A job posted, its location's path.
fn job(client: &Client) -> String {
    let response = client
        .post("http://localhost/eSCL/ScanJobs")
        .send(b"<scan:ScanSettings/>")
        .expect("posted");
    assert_eq!(response.status(), 201);
    let location = response.header("location").expect("a location").to_owned();
    format!(
        "http://localhost{}",
        location.trim_start_matches("http://localhost")
    )
}

// Requirement: decision 0305 -- eSCL over IPP over USB, the LiDE 400's
// capabilities over its interfaces; ipp-usb's default takes the
// `Connection` header out. Technique: specification; oracle: the
// simulator's recorded capabilities and what it heard.
#[test]
fn the_device_s_capabilities_are_asked_over_its_links_without_a_connection_field() {
    let (scanner, _bus, client) = standing(
        Device::lide_400(),
        Faults::default(),
        UsbFaults::default(),
        None,
    );
    for _ in 0..3 {
        assert_eq!(capabilities(&client), Device::lide_400().capabilities());
    }
    assert_eq!(scanner.requests(), vec!["GET /eSCL/ScannerCapabilities"; 3]);
    assert_eq!(scanner.hosts(), vec!["localhost"; 3]);
    assert_eq!(scanner.connection_fields(), vec![""; 3]);
}

// Requirement: SC-23, ipp-usb's `http-connection` -- a device's quirk
// writes its value in every request. Technique: specification; the
// simulator heard the field, which it does not without the quirk (above).
#[test]
fn a_device_s_connection_field_is_written_in_every_request() {
    let (scanner, _bus, client) = standing(
        Device::lide_400(),
        Faults::default(),
        UsbFaults::default(),
        Some("close"),
    );
    capabilities(&client);
    let mut response = client
        .get(CAPABILITIES)
        .header("Connection", "keep-alive")
        .call()
        .expect("answered");
    response.body(u64::MAX).expect("read");
    assert_eq!(scanner.connection_fields(), vec!["close"; 2]);
}

// Requirement: scan.md section 9 -- stray bytes after each answer, and
// packets of no bytes before the first, as devices send them, are no part
// of any response. Technique: fault injection; oracle: the documents.
#[test]
fn stray_bytes_and_empty_packets_between_answers_are_passed_over() {
    let (_scanner, _bus, client) = standing(
        Device::lide_400(),
        Faults::default(),
        UsbFaults {
            zero_length_packets: 2,
            stray_after_answer: b"\r\n\x00\x00".to_vec(),
            ..UsbFaults::default()
        },
        None,
    );
    for _ in 0..4 {
        assert_eq!(capabilities(&client), Device::lide_400().capabilities());
    }
}

// Requirement: SC-8 -- a page abandoned half-read leaves its link ready:
// what is left is read and thrown away before the link carries another,
// with no reset where the device finishes the page. Technique: state
// transition; oracle: the next documents whole, no soft reset made.
#[test]
fn a_page_abandoned_half_read_is_drained_and_its_link_carries_the_next_request() {
    let page = vec![0xa5_u8; 300_000];
    let (scanner, bus, client) = standing(
        Device::lide_400()
            .with_pages(1, &page, "image/jpeg")
            .chunked(),
        Faults::default(),
        UsbFaults::default(),
        None,
    );
    let location = job(&client);
    let mut response = client
        .get(&format!("{location}/NextDocument"))
        .call()
        .expect("answered");
    let mut first = [0; 1000];
    response
        .reader(u64::MAX)
        .read_exact(&mut first)
        .expect("a part of the page");
    drop(response);
    // Both links carry requests again; the abandoned one is drained first.
    for _ in 0..4 {
        assert_eq!(capabilities(&client), Device::lide_400().capabilities());
    }
    assert_eq!((bus.soft_resets(0), bus.soft_resets(1)), (0, 0));
    assert_eq!(scanner.requests().len(), 6);
}

// Requirement: SC-8 -- a page abandoned leaves its interface ready for
// whoever claims it next, though the links it was abandoned on went before
// another request (the scan service's links last one call). Technique:
// state transition, the links dropped with a link abandoned. Oracle:
// observation, the simulator's capabilities read whole over the same
// interface by new links, no soft reset made.
#[test]
fn a_page_abandoned_when_its_links_go_is_drained_before_they_are_gone() {
    let page = vec![0xa5_u8; 300_000];
    let (scanner, bus, interfaces) = ippusb::start(
        Device::lide_400()
            .with_pages(1, &page, "image/jpeg")
            .chunked(),
        Faults::default(),
        1,
        UsbFaults::default(),
    );
    let over = |interface: &Interface| {
        let link = Box::new(Simulated(Channel::new(
            interface.clone(),
            u16::try_from(PACKET).expect("a packet"),
        ))) as Box<dyn Link>;
        Client::over(configuration(), Links::new(vec![link], None))
    };
    let client = over(&interfaces[0]);
    let location = job(&client);
    let mut response = client
        .get(&format!("{location}/NextDocument"))
        .call()
        .expect("answered");
    response
        .reader(u64::MAX)
        .read_exact(&mut [0; 1000])
        .expect("a part of the page");
    drop(response);
    drop(client);
    let again = over(&interfaces[0]);
    assert_eq!(capabilities(&again), Device::lide_400().capabilities());
    assert_eq!(bus.soft_resets(0), 0);
    assert_eq!(scanner.requests().len(), 3);
}

// Requirement: a link ready is taken before one to be made ready, so that
// a request does not wait on another's drain. Technique: state transition;
// oracle: no time spent draining while a ready link was free.
#[test]
fn a_ready_link_is_taken_before_one_still_to_be_drained() {
    let (_scanner, bus, client) = standing(
        Device::lide_400().with_pages(1, &vec![1_u8; 100_000], "image/jpeg"),
        Faults {
            page_pause: Some(10_000),
            ..Faults::default()
        },
        UsbFaults::default(),
        None,
    );
    let location = job(&client);
    let mut response = client
        .get(&format!("{location}/NextDocument"))
        .call()
        .expect("answered");
    response
        .reader(u64::MAX)
        .read_exact(&mut [0; 5000])
        .expect("a part of the page");
    drop(response);
    let began = Instant::now();
    capabilities(&client);
    assert!(began.elapsed() < DRAINED_WITHIN, "{:?}", began.elapsed());
    assert_eq!((bus.soft_resets(0), bus.soft_resets(1)), (0, 0));
}

// Requirement: SC-8 -- a device that does not finish a page abandoned is
// drained for DRAINED_WITHIN, then reset, and usable again within
// MADE_READY_WITHIN, SC-8's two seconds, the drain and the reset together;
// its link carries the next request.
// Technique: state transition with a fault (a page held in flight), on a
// device of one interface, so that the next request needs the link
// abandoned; oracle: one soft reset, the documents whole, the bound held.
#[test]
fn a_page_the_device_holds_is_given_up_after_the_drain_s_bound_and_its_link_reset() {
    let (_scanner, bus, client) = standing_on(
        1,
        Device::lide_400().with_pages(1, &vec![1_u8; 100_000], "image/jpeg"),
        Faults {
            page_pause: Some(10_000),
            ..Faults::default()
        },
        UsbFaults::default(),
        None,
    );
    let location = job(&client);
    let mut response = client
        .get(&format!("{location}/NextDocument"))
        .call()
        .expect("answered");
    response
        .reader(u64::MAX)
        .read_exact(&mut [0; 5000])
        .expect("a part of the page");
    drop(response);
    let began = Instant::now();
    for _ in 0..3 {
        assert_eq!(capabilities(&client), Device::lide_400().capabilities());
    }
    let took = began.elapsed();
    assert_eq!(bus.soft_resets(0), 1, "its link reset, once");
    assert!(took >= DRAINED_WITHIN, "drained first: {took:?}");
    assert!(took < MADE_READY_WITHIN, "SC-8: {took:?}");
}

// Requirement: SC-7 -- a device unplugged in the middle of a page is said
// as gone within a second, never as a time run out; and a request after
// is refused at once. Technique: fault injection (unplug); oracle:
// `Error::device_gone`, and the time it took.
#[test]
fn a_device_unplugged_in_the_middle_of_a_page_is_said_gone_at_once() {
    let (_scanner, bus, client) = standing(
        Device::lide_400().with_pages(1, &vec![1_u8; 100_000], "image/jpeg"),
        Faults {
            page_pause: Some(10_000),
            ..Faults::default()
        },
        UsbFaults::default(),
        None,
    );
    let location = job(&client);
    let mut response = client
        .get(&format!("{location}/NextDocument"))
        .call()
        .expect("answered");
    let mut reader = response.reader(u64::MAX);
    reader
        .read_exact(&mut [0; 5000])
        .expect("a part of the page");
    let unplugged = Instant::now();
    std::thread::spawn({
        let bus = Arc::clone(&bus);
        move || {
            #[expect(
                clippy::disallowed_methods,
                reason = "the unplug 100 ms into the page's read, so it falls in its middle: the test's subject"
            )]
            std::thread::sleep(Duration::from_millis(100));
            bus.unplug();
        }
    });
    let error = reader.read_to_end(&mut Vec::new()).expect_err("cut off");
    assert!(
        unplugged.elapsed() < Duration::from_secs(1),
        "{:?}",
        unplugged.elapsed()
    );
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::NotConnected,
        "{}",
        atomos_error::said(&error)
    );
    drop(reader);
    drop(response);
    let began = Instant::now();
    let error = client.get(CAPABILITIES).call().expect_err("gone");
    assert!(error.device_gone(), "{}", atomos_error::said(&error));
    assert!(began.elapsed() < Duration::from_secs(1));
    assert!(!Error::Timeout(Step::Whole).device_gone());
}

// Requirement: one exchange a link -- a request waits for a free link as
// long as its time to connect allows. Technique: boundary, both links
// held.
#[test]
fn a_request_waits_for_a_free_link_as_long_as_its_time_to_connect() {
    let (_scanner, _bus, client) = standing(
        Device::lide_400().with_pages(1, &vec![1_u8; 100_000], "image/jpeg"),
        Faults {
            page_pause: Some(10_000),
            ..Faults::default()
        },
        UsbFaults::default(),
        None,
    );
    let first = job(&client);
    let second = job(&client);
    let mut held = Vec::new();
    for location in [first, second] {
        let mut response = client
            .get(&format!("{location}/NextDocument"))
            .call()
            .expect("answered");
        response
            .reader(u64::MAX)
            .read_exact(&mut [0; 100])
            .expect("a part");
        held.push(response);
    }
    let began = Instant::now();
    let error = client
        .get(CAPABILITIES)
        .timeout(Step::Connect, Duration::from_millis(300))
        .call()
        .expect_err("no free link");
    assert!(
        matches!(error, Error::Timeout(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert!(began.elapsed() >= Duration::from_millis(300));
    assert!(!error.device_gone());
}

// Requirement: a link reaches its device's `http://localhost` alone.
// Technique: partition of addresses.
#[test]
fn an_address_of_another_host_or_of_tls_is_refused_before_a_link_is_taken() {
    let (scanner, _bus, client) = standing(
        Device::lide_400(),
        Faults::default(),
        UsbFaults::default(),
        None,
    );
    for address in ["http://example.org/eSCL", "https://localhost/eSCL"] {
        let error = client.get(address).call().expect_err("refused");
        assert!(
            matches!(&error, Error::Io(error) if error.kind() == std::io::ErrorKind::InvalidInput),
            "{}",
            atomos_error::said(&error)
        );
    }
    assert_eq!(scanner.requests(), [] as [String; 0]);
}

/// A link that answers every request with one answer, written whole.
struct Canned {
    answer: &'static [u8],
    left: Vec<u8>,
}

impl Canned {
    fn answering(answer: &'static [u8]) -> Arc<Links> {
        Links::new(
            vec![Box::new(Self {
                answer,
                left: Vec::new(),
            })],
            None,
        )
    }
}

impl Link for Canned {
    fn send(&mut self, _bytes: &[u8], _deadline: Option<Instant>) -> std::io::Result<()> {
        self.left = self.answer.to_vec();
        Ok(())
    }

    fn receive(&mut self, buffer: &mut [u8], _deadline: Option<Instant>) -> std::io::Result<usize> {
        if self.left.is_empty() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        let amount = buffer.len().min(self.left.len());
        buffer[..amount].copy_from_slice(&self.left[..amount]);
        self.left.drain(..amount);
        Ok(amount)
    }

    fn reset(&mut self, _deadline: Option<Instant>) -> std::io::Result<()> {
        self.left.clear();
        Ok(())
    }
}

// Requirement: decision 0074's one refusal of framing -- an answer on a
// device's link whose end its framing cannot know is refused as
// `Error::Unframed`, as an answer framed in none the client reads is over
// TCP, never as the system's error alone. Technique: specification;
// oracle: the error's kind.
#[test]
fn an_answer_whose_end_a_link_cannot_know_is_refused_as_unframed() {
    let client = Client::over(
        configuration(),
        Canned::answering(b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\n\r\n"),
    );
    let refused = client.get(CAPABILITIES).call().expect_err("no end");
    assert!(
        matches!(
            refused,
            Error::Unframed(Unframed::Unended(Unended::Unbounded))
        ),
        "{refused:?}"
    );
}

// Requirement: a link's one address is `http://localhost`, plain: a client
// over links told to ask over HTTPS alone asks it all the same.
// Technique: specification; oracle: the answer read.
#[test]
fn a_client_over_links_told_https_alone_asks_its_plain_address() {
    let told = Configuration {
        https_only: true,
        ..configuration()
    };
    let client = Client::over(
        told,
        Canned::answering(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
    );
    let mut answer = client.get(CAPABILITIES).call().expect("answered");
    assert_eq!(answer.body(2).expect("read"), b"ok");
}
