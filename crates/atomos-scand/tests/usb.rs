// SPDX-License-Identifier: Apache-2.0

//! The scan service's scanners on USB end to end (decision 0305, roadmap
//! M22.95; SC-1, SC-7, SC-8, SC-16, SC-19, SC-23): an app's calls over
//! `de.ts13.atomos.Scanner` against the IPP-over-USB simulator of
//! `atomos_device_simulator::usb`, the eSCL simulator
//! (`atomos_escl_simulator`) on it -- the owner's Canon `LiDE 400` on two
//! in-memory interfaces, with its faults and the devices ipp-usb's quirks
//! name -- found as a sysfs would list them, and linked as the service
//! links a device on a machine ([`usb::linked`]).

mod common;

use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atomos_device_simulator::usb::{Bus, Interface, UsbFaults};
use atomos_escl_simulator::{Device, Faults, Scanner};
use atomos_http_agent::Link;
use atomos_json::{Value, json};
use atomos_mdns::browse::{Instance, Unasked};
use atomos_scand::keys;
use atomos_scand::service::{Discovery, Service};
use atomos_scand::serving;
use atomos_scand::usb::{self, Announcements, Attached, Attachment, Listed, Machine};
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;
use atomos_usb::attached;
use atomos_usb::descriptor::{self, Configuration, Endpoint, Setting, Transfer};
use atomos_usb::ippusb::channel::Pipe;
use atomos_varlink::client::Client;

use common::{Journal, Kept, Served, ask, failed, next, service_with};

/// No network: the scanners of these tests are on USB alone.
struct Offline;

impl Discovery for Offline {
    fn found(&self) -> Result<Vec<Instance>, Unasked> {
        Ok(Vec::new())
    }
}

/// A device plugged into a test's USB: as listed, its simulated bus and
/// its interfaces.
struct Plug {
    attached: Attached,
    bus: Arc<Bus>,
    interfaces: Vec<Interface>,
}

/// The interfaces claimed now, each by its device's id and its number.
type Held = Arc<Mutex<Vec<(String, u8)>>>;

/// The test's USB: the devices plugged, how many interfaces each claim
/// took, and the interfaces claimed now.
#[derive(Default)]
struct Plugged {
    plugs: Mutex<Vec<Plug>>,
    claimed: Mutex<Vec<(String, usize)>>,
    held: Held,
}

/// An interface claimed, as usbfs holds one for a descriptor until it is
/// let go: claimed again meanwhile, it is refused `EBUSY`.
struct Claim {
    interface: Interface,
    held: Held,
    key: (String, u8),
}

impl Pipe for Claim {
    fn receive(&mut self, buffer: &mut [u8], timeout: Duration) -> Result<usize, Errno> {
        self.interface.receive(buffer, timeout)
    }

    fn send(&mut self, bytes: &[u8], timeout: Duration) -> Result<usize, Errno> {
        self.interface.send(bytes, timeout)
    }

    fn reset(&mut self, timeout: Duration) -> Result<(), Errno> {
        self.interface.reset(timeout)
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.held
            .lock()
            .expect("held")
            .retain(|key| *key != self.key);
    }
}

/// The test's USB, as the service is handed it.
struct Usb(Arc<Plugged>);

impl Attachment for Usb {
    fn attached(&self) -> Listed {
        let plugs = self.0.plugs.lock().expect("the plugs");
        Listed {
            scanners: plugs.iter().map(|plug| plug.attached.clone()).collect(),
            unread: Vec::new(),
        }
    }

    fn links(&self, device: &Attached, first: bool) -> Result<Vec<Box<dyn Link>>, Errno> {
        let plugs = self.0.plugs.lock().expect("the plugs");
        let plug = plugs
            .iter()
            .find(|plug| plug.attached.id == device.id)
            .ok_or(Errno::NODEV)?;
        let mut claims = 0;
        let links = usb::linked(
            device,
            first,
            || plug.bus.reset(),
            |interface| {
                let key = (device.id.clone(), interface.number);
                let mut held = self.0.held.lock().expect("held");
                if held.contains(&key) {
                    return Err(Errno::BUSY);
                }
                held.push(key.clone());
                claims += 1;
                Ok(Claim {
                    interface: plug.interfaces[usize::from(interface.number) - 1].clone(),
                    held: Arc::clone(&self.0.held),
                    key,
                })
            },
        )?;
        self.0
            .claimed
            .lock()
            .expect("claims")
            .push((device.id.clone(), claims));
        Ok(links)
    }
}

/// A bulk endpoint of 512-byte packets.
fn bulk(address: u8) -> Endpoint {
    Endpoint {
        address,
        transfer: Transfer::Bulk,
        packet: 512,
    }
}

/// The `LiDE 400`'s configuration, as its descriptors read: Canon's own
/// interface 0, and 1 and 2 switching to IPP over USB at setting 1.
fn lide_400_configuration() -> Configuration {
    let switching = |number: u8, out: u8, inward: u8| {
        [0, 1].map(|alternate| Setting {
            interface: number,
            alternate,
            class: if alternate == 1 { 7 } else { 255 },
            subclass: if alternate == 1 { 1 } else { 255 },
            protocol: if alternate == 1 { 4 } else { 255 },
            endpoints: vec![bulk(out), bulk(inward)],
        })
    };
    let mut settings = vec![Setting {
        interface: 0,
        alternate: 0,
        class: 255,
        subclass: 0,
        protocol: 255,
        endpoints: vec![bulk(0x07), bulk(0x88)],
    }];
    settings.extend(switching(1, 0x03, 0x86));
    settings.extend(switching(2, 0x0a, 0x8b));
    Configuration { value: 1, settings }
}

/// A device as sysfs lists it: the `LiDE 400`'s configuration under
/// `vendor` and `product`, named `manufacturer` and `name`, at `port`.
fn listed(
    vendor: u16,
    product: u16,
    manufacturer: &str,
    name: &str,
    port: &str,
) -> attached::Attached {
    attached::Attached {
        port: port.to_owned(),
        bus: 1,
        number: 2,
        device: descriptor::Device {
            vendor,
            product,
            class: 0,
            configurations: vec![lide_400_configuration()],
        },
        configuration: Some(1),
        manufacturer: Some(manufacturer.to_owned()),
        product: Some(name.to_owned()),
        serial: None,
    }
}

/// The owner's `LiDE 400` as sysfs lists it.
fn lide_400() -> attached::Attached {
    listed(0x04a9, 0x1912, "Canon", "LiDE 400", "1-1")
}

/// A service over `plugged`, on USB alone.
fn served(plugged: &Arc<Plugged>) -> Served<Offline> {
    service_with(Offline, "keys", |service| {
        service.with_usb(Usb(Arc::clone(plugged)))
    })
}

/// `device` plugged as `listed`, on two simulated interfaces with
/// `faults` and `usb`: its scanner and bus.
fn plug(
    plugged: &Arc<Plugged>,
    listed: &attached::Attached,
    device: Device,
    faults: Faults,
    usb: UsbFaults,
) -> (Scanner, Arc<Bus>, Option<String>) {
    let (bus, interfaces) = Bus::attached(2, usb);
    let scanner = Scanner::over_usb(device, faults, &bus);
    let attached = usb::scanners(std::slice::from_ref(listed)).pop();
    let id = attached.as_ref().map(|attached| attached.id.clone());
    if let Some(attached) = attached {
        plugged.plugs.lock().expect("the plugs").push(Plug {
            attached,
            bus: Arc::clone(&bus),
            interfaces,
        });
    }
    (scanner, bus, id)
}

/// `ListScanners` asked of `served` over `client` until `done` holds of its
/// reply or `within` of `since` passed: asked again each time the service
/// says something -- a question whether a device scans says what it came
/// to once it is kept, which a list then answers from -- never after a
/// pause. The last reply, and when it came after `since`.
fn listed_until(
    served: &Served<Offline>,
    client: &mut Client,
    since: Instant,
    within: Duration,
    done: impl Fn(&Value) -> bool,
) -> (Value, Duration) {
    loop {
        // Marked before the list, so that a line said while it is asked
        // is not missed.
        let mark = served.said_so_far();
        let answer = ask(client, "ListScanners", &json!({}), false);
        let listed = Value::Object(answer.reply.parameters);
        let took = since.elapsed();
        if done(&listed) || took >= within || !served.said_past(mark, within.saturating_sub(took)) {
            return (listed, took);
        }
    }
}

/// `ListScanners` of `served` over `client` once no device is being asked
/// any more.
fn settled(served: &Served<Offline>, client: &mut Client) -> Value {
    let (listed, _) = listed_until(
        served,
        client,
        Instant::now(),
        Timeout::Answer.duration(),
        |listed| listed["pending"] == json!([]),
    );
    assert_eq!(listed["pending"], json!([]), "still asked: {listed}");
    listed
}

/// How many times the test's USB claimed the interfaces of the device `id`.
fn claims_of(plugged: &Plugged, id: &str) -> usize {
    plugged
        .claimed
        .lock()
        .expect("claims")
        .iter()
        .filter(|(claimed, _)| claimed == id)
        .count()
}

// Requirement: SC-1 and decision 0305 -- a scanner on USB is listed within
// a second of the announcement that it was plugged, by the make and model
// its capabilities say, as secure and needing no key, beside a device that
// does not answer whether it scans: that one is named as being asked for
// its question's bound alone, holds no list and no other device, and is
// asked once a plug. A device that carries IPP over USB but no eSCL -- a
// printer -- is not listed, and neither is one ipp-usb's quirks do not
// serve, which is never asked. Technique: partition, and a breaker -- the
// silent device beside the good one. Oracle: the simulators' capabilities
// and what they heard, the claims made, the lists and their times.
#[test]
fn a_scanner_on_usb_is_listed_within_a_second_of_its_announcement_beside_a_silent_device() {
    let plugged = Arc::new(Plugged::default());
    let (lide, _bus, lide_id) = plug(
        &plugged,
        &lide_400(),
        Device::lide_400(),
        Faults::default(),
        UsbFaults::default(),
    );
    let printer = listed(0x03f0, 0x0102, "HP", "OfficeJet 250", "1-2");
    let (printer, _bus, printer_id) = plug(
        &plugged,
        &printer,
        Device::lide_400().with_capabilities(b"<html>a printer</html>"),
        Faults::default(),
        UsbFaults::default(),
    );
    let blacklisted = listed(0x03f0, 0x0103, "HP Inc.", "HP Laser MFP 135a", "1-3");
    let (unserved, _bus, unserved_id) = plug(
        &plugged,
        &blacklisted,
        Device::lide_400(),
        Faults::default(),
        UsbFaults::default(),
    );
    assert_eq!(unserved_id, None, "its quirks say it is not served");
    let mut silent = lide_400();
    silent.port = "4-1".to_owned();
    silent.number = 5;
    let (mute, _bus, mute_id) = plug(
        &plugged,
        &silent,
        Device::lide_400(),
        Faults::default(),
        UsbFaults {
            answering: Some(0),
            ..UsbFaults::default()
        },
    );
    let mute_id = mute_id.expect("an id");
    let served = served(&plugged);
    let mut client = served.connect();
    let only_the_silent_one_asked = json!([{ "name": "Canon LiDE 400", "address": "usb:4-1" }]);
    let announced = Instant::now();
    served.service.usb_changed();
    let (listed, took) = listed_until(
        &served,
        &mut client,
        announced,
        Duration::from_secs(1),
        |listed| listed["pending"] == only_the_silent_one_asked,
    );
    assert!(took < Duration::from_secs(1), "SC-1: {took:?}");
    let lide_listed = json!([
        { "id": lide_id.expect("an id"), "name": "Canon LiDE 400", "address": "usb:1-1",
          "secure": true, "keyConfirmed": true },
    ]);
    assert_eq!(
        listed,
        json!({ "scanners": lide_listed, "pending": only_the_silent_one_asked })
    );
    assert_eq!(lide.requests(), ["GET /eSCL/ScannerCapabilities"]);
    assert_eq!(printer.requests(), ["GET /eSCL/ScannerCapabilities"]);
    assert_eq!(unserved.requests(), [] as [String; 0]);
    // The silent one is named as being asked for its question's bound,
    // and no longer.
    let (listed, took) = listed_until(
        &served,
        &mut client,
        announced,
        Duration::from_secs(5),
        |listed| listed["pending"] == json!([]),
    );
    assert!(
        took >= Duration::from_secs(3) && took < Duration::from_secs(5),
        "{took:?}"
    );
    assert_eq!(listed, json!({ "scanners": lide_listed, "pending": [] }));
    assert_eq!(mute.requests(), [] as [String; 0]);
    let said = served.said();
    // What each question came to, said once: the scanner, the printer,
    // and the silent one.
    for line in [
        "<6>atomos-scand: the device Canon LiDE 400 on USB 1-1 scans: Canon LiDE 400",
        " on USB 1-2 answered as no scanner",
        "<6>atomos-scand: the device Canon LiDE 400 on USB 4-1 could not be asked whether it scans",
    ] {
        assert!(said.contains(line), "{line}: {said}");
    }
    assert_eq!(said.lines().count(), 3, "{said}");
    // Asked once a plug: a list after asks nothing, and a call that names
    // the printer is told it is no scanner without asking it again.
    ask(&mut client, "ListScanners", &json!({}), false);
    let answer = ask(
        &mut client,
        "GetCapabilities",
        &json!({ "scanner": printer_id.expect("an id") }),
        false,
    );
    assert_eq!(
        failed(&answer).0,
        Some("de.ts13.atomos.Scanner.NoSuchScanner")
    );
    assert_eq!(lide.requests().len(), 1);
    assert_eq!(printer.requests().len(), 1);
    assert_eq!(claims_of(&plugged, &mute_id), 1);
}

/// udev's announcements as a test tells them: each a wait's answer --
/// whether one may be of a device on USB --, and their end where the test
/// drops its end. udev's own reader takes root's events alone, which a test
/// that runs as a user cannot send; what it makes of each is
/// `usb::Announcements`', tested beside it.
struct Told(std::sync::mpsc::Receiver<bool>);

impl usb::Following for Told {
    fn next(&mut self) -> Result<bool, Errno> {
        self.0.recv().map_err(|_| Errno::SHUTDOWN)
    }
}

// Requirement: SC-1 -- the machine's USB is followed while the service
// runs: an announcement of a device on USB has each new plug asked at
// once, before any list, within SC-1's second; one that names no device
// on USB has nothing read; where the announcements cannot be listened to,
// or end, it is said. Technique: state transition over announcements the
// test tells, and udev's socket ended. Oracle: what the simulator heard
// and when, and the journal.
#[test]
fn an_announcement_of_a_device_on_usb_has_it_asked_before_any_list() {
    let plugged = Arc::new(Plugged::default());
    let served = served(&plugged);
    // Announcements one by one: one that names no device on USB has
    // nothing read, one of a device on USB its plug asked.
    let (one_by_one, told) = std::sync::mpsc::channel();
    serving::followed(&served.service, Ok(Told(told))).expect("followed");
    let (first, _bus, _) = plug(
        &plugged,
        &lide_400(),
        Device::lide_400(),
        Faults::default(),
        UsbFaults::default(),
    );
    let announced = Instant::now();
    one_by_one.send(false).expect("announced");
    one_by_one.send(true).expect("announced");
    // Asked, and what it said kept and said, within SC-1's second.
    assert!(
        served.says("on USB 1-1 scans: ", Timeout::Answer),
        "{}",
        served.said()
    );
    assert!(
        announced.elapsed() < Duration::from_secs(1),
        "SC-1: {:?}",
        announced.elapsed()
    );
    assert_eq!(first.requests(), ["GET /eSCL/ScannerCapabilities"]);
    plugged.plugs.lock().expect("the plugs").clear();
    // Announcements that end, the last before their end heard.
    let (ending, told) = std::sync::mpsc::channel();
    let following = serving::followed(&served.service, Ok(Told(told))).expect("followed");
    let mut moved = lide_400();
    moved.port = "1-3".to_owned();
    let (lide, _bus, _) = plug(
        &plugged,
        &moved,
        Device::lide_400(),
        Faults::default(),
        UsbFaults::default(),
    );
    let announced = Instant::now();
    ending.send(true).expect("announced");
    assert!(
        served.says("on USB 1-3 scans: ", Timeout::Answer),
        "{}",
        served.said()
    );
    assert!(
        announced.elapsed() < Duration::from_secs(1),
        "SC-1: asked within a second of its announcement, not {:?}",
        announced.elapsed()
    );
    assert_eq!(lide.requests(), ["GET /eSCL/ScannerCapabilities"]);
    drop(ending);
    following.join().expect("followed to the end");
    assert!(
        served
            .said()
            .contains("udev's announcements of the machine's USB ended"),
        "{}",
        served.said()
    );
    // udev's socket itself, ended: its end said as the service's thread
    // ends.
    let (written, theirs) = UnixStream::pair().expect("a pair");
    written.shutdown(std::net::Shutdown::Write).expect("shut");
    serving::followed(
        &served.service,
        Ok(Announcements::over(OwnedFd::from(theirs))),
    )
    .expect("followed")
    .join()
    .expect("followed to the end");
    assert_eq!(
        served
            .said()
            .matches("udev's announcements of the machine's USB ended")
            .count(),
        2,
        "{}",
        served.said()
    );
    // None to listen to: said, and nothing followed.
    assert!(serving::followed::<_, Announcements>(&served.service, Err(Errno::ACCESS)).is_none());
    assert!(
        served
            .said()
            .contains("udev's announcements of the machine's USB could not be listened to"),
        "{}",
        served.said()
    );
    // The kernel lets a process without privilege listen to udev's group.
    assert!(Announcements::open().is_ok());
}

// Requirement: decision 0305 -- the LiDE 400 scans over IPP over USB, JPEG
// its format, each page a descriptor. Technique: specification; oracle:
// the simulator's pages and the settings it was posted.
#[test]
fn a_scan_over_usb_hands_over_each_page_as_a_descriptor() {
    let plugged = Arc::new(Plugged::default());
    let page: Vec<u8> = (0..150_000_u32).map(|index| (index % 253) as u8).collect();
    let (lide, _bus, id) = plug(
        &plugged,
        &lide_400(),
        Device::lide_400()
            .with_pages(2, &page, "image/jpeg")
            .chunked(),
        Faults::default(),
        UsbFaults {
            stray_after_answer: b"\r\n".to_vec(),
            ..UsbFaults::default()
        },
    );
    let id = id.expect("an id");
    let served = served(&plugged);
    let mut client = served.connect();
    let mut answer = ask(
        &mut client,
        "Scan",
        &json!({ "scanner": id, "input": "platen", "resolution": 300 }),
        true,
    );
    for number in 1..=2 {
        assert_eq!(answer.reply.error, None, "{}", served.said());
        let mut read = Vec::new();
        std::fs::File::from(answer.descriptors.remove(0))
            .read_to_end(&mut read)
            .expect("the page");
        assert_eq!(read, page, "page {number}");
        answer = next(&mut client);
        assert_eq!(
            Value::Object(answer.reply.parameters.clone()),
            json!({ "page": number, "format": "image/jpeg", "bytes": page.len() })
        );
        answer = next(&mut client);
    }
    assert_eq!(
        Value::Object(answer.reply.parameters),
        json!({ "pages": 2, "lossy": true })
    );
    assert_eq!(lide.settings_posted().len(), 1);
    assert_eq!(lide.deleted(), 0);
    assert_eq!(
        lide.hosts()
            .iter()
            .filter(|host| *host != "localhost")
            .count(),
        0
    );
    // The list's question, then the scan: each claimed both interfaces.
    let claims: Vec<usize> = plugged
        .claimed
        .lock()
        .expect("claims")
        .iter()
        .map(|(_, claims)| *claims)
        .collect();
    assert_eq!(claims, [2, 2]);
}

// Requirement: SC-7 -- a scanner unplugged in the middle of a page is said
// as gone within a second, never as a time run out, and the service goes
// on. Technique: fault injection (unplug); oracle: the error and its time.
#[test]
fn a_scanner_unplugged_in_the_middle_of_a_page_is_said_disconnected_at_once() {
    let plugged = Arc::new(Plugged::default());
    let (_lide, bus, id) = plug(
        &plugged,
        &lide_400(),
        Device::lide_400().with_pages(1, &vec![3_u8; 200_000], "image/jpeg"),
        Faults {
            page_pause: Some(20_000),
            ..Faults::default()
        },
        UsbFaults::default(),
    );
    let id = id.expect("an id");
    let served = served(&plugged);
    let mut client = served.connect();
    let mut begun = ask(
        &mut client,
        "Scan",
        &json!({ "scanner": id, "input": "platen" }),
        true,
    );
    assert_eq!(
        begun.reply.parameters["page"],
        json!(1),
        "{}",
        served.said()
    );
    let mut page = std::fs::File::from(begun.descriptors.remove(0));
    page.read_exact(&mut vec![0; 20_000])
        .expect("the page's first part");
    let unplugged = Instant::now();
    bus.unplug();
    let ended = next(&mut client);
    assert!(
        unplugged.elapsed() < Duration::from_secs(1),
        "SC-7: {:?}",
        unplugged.elapsed()
    );
    assert_eq!(
        failed(&ended),
        (
            Some("de.ts13.atomos.Scanner.Disconnected"),
            json!({ "scanner": id })
        )
    );
    // Gone from the machine, it is no longer found.
    plugged.plugs.lock().expect("the plugs").clear();
    let answer = ask(
        &mut client,
        "GetCapabilities",
        &json!({ "scanner": id }),
        false,
    );
    assert_eq!(
        failed(&answer).0,
        Some("de.ts13.atomos.Scanner.Disconnected")
    );
}

// Requirement: SC-8 -- an app that goes cancels its scan: the job is told
// to stop over the other interface, and the scanner is usable again within
// two seconds without a new plug. Technique: state transition; oracle:
// the simulator's cancel and the next call answered in time.
#[test]
fn an_app_that_goes_cancels_over_the_other_interface_and_the_scanner_is_usable_again() {
    let plugged = Arc::new(Plugged::default());
    let (lide, _bus, id) = plug(
        &plugged,
        &lide_400(),
        Device::lide_400().with_pages(1, &vec![4_u8; 200_000], "image/jpeg"),
        Faults {
            page_pause: Some(20_000),
            ..Faults::default()
        },
        UsbFaults::default(),
    );
    let id = id.expect("an id");
    let served = served(&plugged);
    let mut first = served.connect();
    let begun = ask(
        &mut first,
        "Scan",
        &json!({ "scanner": id, "input": "platen" }),
        true,
    );
    assert_eq!(
        begun.reply.parameters["page"],
        json!(1),
        "{}",
        served.said()
    );
    // The journal's line comes last: written by the thread that told the
    // scanner, after the scanner heard it and was let go. Held back until
    // the scanner answers again, it comes after all that is asserted here
    // in every run; any other line is written as it is said.
    let stopped = format!("the scanner {id} was told to stop its job");
    served.journal.hold(&stopped);
    let gone = Instant::now();
    drop(begun);
    drop(first);
    assert!(
        lide.wait_deleted(1, Timeout::Answer.duration()),
        "no job cancelled"
    );
    let mut second = served.connect();
    let answer = ask(
        &mut second,
        "GetCapabilities",
        &json!({ "scanner": id }),
        false,
    );
    assert_eq!(answer.reply.error, None, "{}", served.said());
    assert!(
        gone.elapsed() < Duration::from_secs(2),
        "SC-8: usable again after {:?}",
        gone.elapsed()
    );
    // The cancel said as done, waited for as the journal says it, and
    // nothing amiss.
    served.journal.let_go();
    assert!(served.says(&stopped, Timeout::Answer), "{}", served.said());
    // Nothing amiss: the service said its account of each step -- the
    // device asked, the scan's end, each connection's -- and no warning.
    let said = served.said();
    assert!(
        said.lines()
            .all(|line| line.starts_with("<6>atomos-scand: ")),
        "{said}"
    );
}

// Requirement: the tests' own gate on the service's journal, by which the
// SC-8 test meets its line last -- the line held holds back that line
// alone: another line is written as it is said, and the held one once let
// go. Technique: state transition,
// held, another line, let go. Oracle: what the journal holds at each step.
#[test]
fn a_journal_held_at_a_line_holds_that_line_alone() {
    let kept = Arc::new(Kept::default());
    kept.hold("was told to stop");
    let mut stopping = Journal(Arc::clone(&kept));
    let writer = std::thread::spawn(move || {
        stopping
            .write_all(b"<6>atomos-scand: the scanner s was told to stop its job\n")
            .expect("written");
    });
    Journal(Arc::clone(&kept))
        .write_all(b"<6>atomos-scand: another line\n")
        .expect("written");
    assert_eq!(kept.said(), "<6>atomos-scand: another line\n");
    kept.let_go();
    writer.join().expect("the held line written");
    assert_eq!(
        kept.said(),
        "<6>atomos-scand: another line\n<6>atomos-scand: the scanner s was told to stop its job\n"
    );
}

// Requirement: SC-19 and ipp-usb's mapping of each request to a free
// interface -- while a scan holds a page on one interface, another app's
// question goes over the other, the device claimed once for both.
// Technique: scenario. Oracle: observation, the answer and the claims the
// test's USB counted, which refuses a second claim as usbfs does.
#[test]
fn another_app_s_question_during_a_scan_goes_over_the_scan_s_other_interface() {
    let plugged = Arc::new(Plugged::default());
    let (lide, _bus, id) = plug(
        &plugged,
        &lide_400(),
        Device::lide_400()
            .with_pages(1, &vec![5_u8; 200_000], "image/jpeg")
            .chunked(),
        Faults {
            page_pause: Some(20_000),
            ..Faults::default()
        },
        UsbFaults::default(),
    );
    let id = id.expect("an id");
    let served = served(&plugged);
    let mut first = served.connect();
    let begun = ask(
        &mut first,
        "Scan",
        &json!({ "scanner": id, "input": "platen" }),
        true,
    );
    assert_eq!(
        begun.reply.parameters["page"],
        json!(1),
        "{}",
        served.said()
    );
    let mut second = served.connect();
    let answer = ask(
        &mut second,
        "GetCapabilities",
        &json!({ "scanner": id }),
        false,
    );
    assert_eq!(answer.reply.error, None, "{}", served.said());
    assert_eq!(
        answer.reply.parameters["makeAndModel"],
        json!("Canon LiDE 400")
    );
    let claims: Vec<usize> = plugged
        .claimed
        .lock()
        .expect("claims")
        .iter()
        .map(|(_, claims)| *claims)
        .collect();
    assert_eq!(
        claims,
        [2, 2],
        "the question whether it scans, then the scan's"
    );
    // The first app goes: its job is cancelled over the interface the
    // question left free, and the page it held ends, in its chunks.
    drop(begun);
    drop(first);
    assert!(
        lide.wait_deleted(1, Timeout::Answer.duration()),
        "no job cancelled"
    );
}

// Requirement: a scanner's id names the device wherever it is plugged (SC-7:
// a device gone and back is reached again) -- plugged again on a new
// number, it is reached at its new plug by the id the app knows, and asked
// anew whether it scans. Technique: state transition, listed, unplugged,
// plugged again. Oracle: observation, which simulator heard the calls.
#[test]
fn a_scanner_plugged_again_is_reached_at_its_new_plug_by_the_same_id() {
    let plugged = Arc::new(Plugged::default());
    let mut listed = lide_400();
    listed.serial = Some("KM0123".to_owned());
    let (old, _bus, id) = plug(
        &plugged,
        &listed,
        Device::lide_400(),
        Faults::default(),
        UsbFaults::default(),
    );
    let id = id.expect("an id");
    let served = served(&plugged);
    let mut client = served.connect();
    settled(&served, &mut client);
    plugged.plugs.lock().expect("the plugs").clear();
    listed.number = 3;
    let (new, _bus, again) = plug(
        &plugged,
        &listed,
        Device::lide_400(),
        Faults::default(),
        UsbFaults::default(),
    );
    assert_eq!(again.as_deref(), Some(id.as_str()));
    let answer = ask(
        &mut client,
        "GetCapabilities",
        &json!({ "scanner": id }),
        false,
    );
    assert_eq!(answer.reply.error, None, "{}", served.said());
    assert_eq!(old.requests(), ["GET /eSCL/ScannerCapabilities"]);
    assert_eq!(
        new.requests(),
        [
            "GET /eSCL/ScannerCapabilities",
            "GET /eSCL/ScannerCapabilities"
        ]
    );
    // Plugged again as what scans no more -- a device of the same name
    // that answers as a printer: no such scanner.
    plugged.plugs.lock().expect("the plugs").clear();
    listed.number = 4;
    plug(
        &plugged,
        &listed,
        Device::lide_400().with_capabilities(b"<html>a printer</html>"),
        Faults::default(),
        UsbFaults::default(),
    );
    let answer = ask(
        &mut client,
        "GetCapabilities",
        &json!({ "scanner": id }),
        false,
    );
    assert_eq!(
        failed(&answer).0,
        Some("de.ts13.atomos.Scanner.NoSuchScanner")
    );
}

// Requirement: SC-1 -- a list never waits for a device: one that asks to
// be asked later (`503`) is named as being asked, and asked again at the
// next list until it answers, and is then listed. Technique: state
// transition of the device's answers. Oracle: observation, the lists, what
// the simulator heard and the journal.
#[test]
fn a_device_busy_now_is_asked_again_at_the_next_list_until_it_answers() {
    let plugged = Arc::new(Plugged::default());
    let mut later = lide_400();
    later.port = "4-2".to_owned();
    later.number = 3;
    let (busy, _bus, busy_id) = plug(
        &plugged,
        &later,
        Device::lide_400(),
        Faults {
            unavailable_before_document: 1,
            ..Faults::default()
        },
        UsbFaults::default(),
    );
    let busy_id = busy_id.expect("an id");
    let served = served(&plugged);
    let mut client = served.connect();
    let began = Instant::now();
    let answer = ask(&mut client, "ListScanners", &json!({}), false);
    assert!(
        began.elapsed() < Duration::from_secs(1),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(
        Value::Object(answer.reply.parameters),
        json!({ "scanners": [], "pending": [{ "name": "Canon LiDE 400", "address": "usb:4-2" }] })
    );
    let (listed, _) = listed_until(
        &served,
        &mut client,
        began,
        Timeout::Answer.duration(),
        |listed| listed["scanners"][0]["id"] == json!(busy_id),
    );
    assert_eq!(listed["scanners"][0]["id"], json!(busy_id), "{listed}");
    assert_eq!(
        busy.requests(),
        [
            "GET /eSCL/ScannerCapabilities",
            "GET /eSCL/ScannerCapabilities"
        ]
    );
    let said = served.said();
    assert!(said.contains("on USB 4-2 could not be asked"), "{said}");
}

// Requirement: a scanner on USB shows no key, and none is confirmed for
// it. Technique: partition of ConfirmKey's scanners.
#[test]
fn no_key_is_confirmed_for_a_scanner_on_usb() {
    let plugged = Arc::new(Plugged::default());
    let (_lide, _bus, id) = plug(
        &plugged,
        &lide_400(),
        Device::lide_400(),
        Faults::default(),
        UsbFaults::default(),
    );
    let served = served(&plugged);
    let mut client = served.connect();
    let fingerprint = atomos_cryptography::tls::Fingerprint::of(b"a key").to_string();
    let answer = ask(
        &mut client,
        "ConfirmKey",
        &json!({ "scanner": id.expect("an id"), "fingerprint": fingerprint }),
        false,
    );
    assert_eq!(
        failed(&answer),
        (
            Some("de.ts13.atomos.Scanner.Unsupported"),
            json!({ "setting": "key" })
        )
    );
}

/// What a device left waiting from an earlier host: an answer whole, which
/// a device not reset hands the next request.
const LEFT_WAITING: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nstale";

// Requirement: SC-23, ipp-usb's `init-reset = soft` -- the HP OfficeJet
// Pro 8710's interfaces are soft-reset before its first request.
// Technique: a scenario that fails without the quirk: the LiDE 400, not
// reset, hands the answer left waiting to the first request and is no
// scanner; the 8710 is reset and is.
#[test]
fn a_device_whose_quirk_says_so_is_soft_reset_before_its_first_request() {
    let plugged = Arc::new(Plugged::default());
    let stale = UsbFaults {
        left_waiting: LEFT_WAITING.to_vec(),
        ..UsbFaults::default()
    };
    let officejet = listed(0x03f0, 0x0104, "HP", "OfficeJet Pro 8710", "1-4");
    let (_officejet, officejet_bus, officejet_id) = plug(
        &plugged,
        &officejet,
        Device::lide_400(),
        Faults::default(),
        stale.clone(),
    );
    let (_lide, lide_bus, _) = plug(
        &plugged,
        &lide_400(),
        Device::lide_400(),
        Faults::default(),
        stale,
    );
    let served = served(&plugged);
    let mut client = served.connect();
    let settled = settled(&served, &mut client);
    let listed = &settled["scanners"];
    assert_eq!(listed.as_array().map(Vec::len), Some(1), "{listed}");
    assert_eq!(listed[0]["id"], json!(officejet_id.expect("an id")));
    assert_eq!(
        (officejet_bus.soft_resets(0), officejet_bus.soft_resets(1)),
        (1, 1)
    );
    assert_eq!((lide_bus.soft_resets(0), lide_bus.soft_resets(1)), (0, 0));
    // Once a plug, as ipp-usb resets a device it starts to serve: the
    // calls after the first reset nothing.
    let answer = ask(
        &mut client,
        "GetCapabilities",
        &json!({ "scanner": listed[0]["id"] }),
        false,
    );
    assert_eq!(answer.reply.error, None);
    assert_eq!(
        (officejet_bus.soft_resets(0), officejet_bus.soft_resets(1)),
        (1, 1)
    );
}

// Requirement: SC-23, ipp-usb's `init-reset = hard` -- the Xerox B205 is
// reset on its port before its interfaces are first claimed, once a plug.
// Technique: a scenario that fails without the quirk (as above), and its
// calls after. Oracle: observation, the simulator's resets.
#[test]
fn a_device_whose_quirk_says_so_is_reset_on_its_port_before_it_is_claimed() {
    let plugged = Arc::new(Plugged::default());
    let xerox = listed(0x0924, 0x42e8, "Xerox", "B205", "2-1");
    let (_xerox, bus, id) = plug(
        &plugged,
        &xerox,
        Device::lide_400(),
        Faults::default(),
        UsbFaults {
            left_waiting: LEFT_WAITING.to_vec(),
            ..UsbFaults::default()
        },
    );
    let served = served(&plugged);
    let mut client = served.connect();
    let id = id.expect("an id");
    for _ in 0..2 {
        let answer = ask(
            &mut client,
            "GetCapabilities",
            &json!({ "scanner": id }),
            false,
        );
        assert_eq!(answer.reply.error, None, "{}", served.said());
    }
    assert_eq!(bus.hard_resets(), 1);
}

// Requirement: SC-23, ipp-usb's `usb-max-interfaces` and `http-connection`
// -- the HP ScanJet Pro 4500 fn1 uses one interface, whose second never
// answers; the OfficeJet Pro 8730's requests say `Connection: close`.
// Technique: scenarios of each quirk; oracle: the claims made, and what
// the simulator heard.
#[test]
fn a_device_s_quirks_bound_its_interfaces_and_write_its_connection_field() {
    let plugged = Arc::new(Plugged::default());
    let scanjet = listed(0x03f0, 0x0105, "HP", "ScanJet Pro 4500 fn1", "3-1");
    let (scanjet, _bus, scanjet_id) = plug(
        &plugged,
        &scanjet,
        Device::lide_400().with_pages(1, b"page", "image/jpeg"),
        Faults::default(),
        UsbFaults {
            answering: Some(1),
            ..UsbFaults::default()
        },
    );
    let officejet = listed(0x03f0, 0x0106, "HP", "OfficeJet Pro 8730", "3-2");
    let (officejet, _bus, officejet_id) = plug(
        &plugged,
        &officejet,
        Device::lide_400(),
        Faults::default(),
        UsbFaults::default(),
    );
    let served = served(&plugged);
    let mut client = served.connect();
    let scanjet_id = scanjet_id.expect("an id");
    let mut answer = ask(
        &mut client,
        "Scan",
        &json!({ "scanner": scanjet_id, "input": "platen" }),
        true,
    );
    while answer.reply.continues {
        assert_eq!(answer.reply.error, None, "{}", served.said());
        answer = next(&mut client);
    }
    assert_eq!(
        answer.reply.parameters["pages"],
        json!(1),
        "{}",
        served.said()
    );
    let claims = plugged.claimed.lock().expect("claims").clone();
    let of_scanjet: Vec<usize> = claims
        .iter()
        .filter(|(id, _)| *id == scanjet_id)
        .map(|(_, claims)| *claims)
        .collect();
    assert_eq!(
        of_scanjet,
        [1, 1],
        "its list's question and its scan, one interface each"
    );
    assert_eq!(
        scanjet.requests().first().map(String::as_str),
        Some("GET /eSCL/ScannerCapabilities")
    );
    let answer = ask(
        &mut client,
        "GetCapabilities",
        &json!({ "scanner": officejet_id.expect("an id") }),
        false,
    );
    assert_eq!(answer.reply.error, None);
    assert!(
        officejet
            .connection_fields()
            .iter()
            .all(|field| field == "close")
    );
    assert_eq!(officejet.connection_fields().len(), 2);
}

// Requirement: a device that cannot be opened or claimed is not listed:
// one gone silently, one kept by anything else said on the journal with
// why. Technique: partition of usbfs's answers.
#[test]
fn a_device_that_cannot_be_claimed_is_not_listed_and_what_kept_it_is_said() {
    struct Refusing(Errno, Attached);
    impl Attachment for Refusing {
        fn attached(&self) -> Listed {
            Listed {
                scanners: vec![self.1.clone()],
                unread: Vec::new(),
            }
        }
        fn links(&self, _: &Attached, _: bool) -> Result<Vec<Box<dyn Link>>, Errno> {
            Err(self.0)
        }
    }
    let attached = usb::scanners(&[lide_400()]).pop().expect("the LiDE 400");
    for (errno, said_why) in [
        (Errno::NODEV, false),
        (Errno::NOENT, false),
        (Errno::BUSY, true),
    ] {
        let served = service_with(Offline, "keys", |service| {
            service.with_usb(Refusing(errno, attached.clone()))
        });
        let mut client = served.connect();
        // Never found, as it never answered whether it scans: no such
        // scanner, and nothing said for a device gone.
        let answer = ask(
            &mut client,
            "GetCapabilities",
            &json!({ "scanner": attached.id }),
            false,
        );
        assert_eq!(
            failed(&answer).0,
            Some("de.ts13.atomos.Scanner.NoSuchScanner")
        );
        let said = served.said();
        if said_why {
            assert!(
                said.contains(&format!(
                    "the scanner {} on USB 1-1 could not be opened: ",
                    attached.id
                )),
                "{said}"
            );
        } else {
            assert_eq!(said, "");
        }
    }
}

// Requirement: SC-1 -- the machine's USB is found as sysfs lists it; a
// node that is not there, or no device's, refuses its claim. Technique:
// specification over a sysfs and a /dev/bus/usb of the test's own.
#[test]
fn the_machine_s_usb_is_listed_from_sysfs_and_a_node_that_is_no_device_refuses_a_claim() {
    let root = tempfile::tempdir().expect("a root");
    let device = root.path().join("sys/bus/usb/devices/1-1");
    std::fs::create_dir_all(&device).expect("a directory");
    let descriptors: Vec<u8> = [
        vec![
            18, 1, 0, 2, 0, 0, 0, 64, 0xa9, 0x04, 0x12, 0x19, 0, 1, 1, 2, 3, 1,
        ],
        vec![9, 2, 9 + 9 + 14, 0, 1, 1, 0, 0x80, 250],
        vec![9, 4, 1, 1, 2, 7, 1, 4, 0],
        vec![7, 5, 0x03, 2, 0, 2, 0],
        vec![7, 5, 0x86, 2, 0, 2, 0],
    ]
    .concat();
    for (name, bytes) in [
        ("busnum", b"1\n".to_vec()),
        ("devnum", b"2\n".to_vec()),
        ("bConfigurationValue", b"1\n".to_vec()),
        ("descriptors", descriptors),
        ("manufacturer", b"Canon\n".to_vec()),
        ("product", b"LiDE 400\n".to_vec()),
    ] {
        std::fs::write(device.join(name), bytes).expect("written");
    }
    // And a device whose files do not read.
    let broken = root.path().join("sys/bus/usb/devices/1-2");
    std::fs::create_dir_all(&broken).expect("a directory");
    std::fs::write(broken.join("busnum"), b"one\n").expect("written");
    let machine = Machine::at(&root.path().join("sys"), &root.path().join("dev/bus/usb"));
    let listed = machine.attached();
    let found = listed.scanners;
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].name.as_str(), found[0].port.as_str()),
        ("Canon LiDE 400", "1-1")
    );
    assert_eq!(listed.unread.len(), 1, "{:?}", listed.unread);
    assert!(listed.unread[0].starts_with("1-2: "), "{:?}", listed.unread);
    assert_eq!(machine.links(&found[0], true).err(), Some(Errno::NOENT));
    // The service says why it passed the device over.
    let journal = Arc::new(Kept::default());
    let service = Service::new(
        Offline,
        keys::Store::at(&root.path().join("keys")),
        Box::new(Journal(Arc::clone(&journal))),
    )
    .with_usb(machine.clone());
    let reply = service.list();
    assert_eq!(reply.parameters["scanners"], json!([]));
    assert_eq!(
        reply.parameters["pending"],
        json!([{ "name": "Canon LiDE 400", "address": "usb:1-1" }])
    );
    let said = journal.said();
    assert!(
        said.contains("a device on USB was passed over: 1-2: "),
        "{said}"
    );
    // A node that is a file, no device: the claim is the kernel's refusal.
    let node = root.path().join("dev/bus/usb/001/002");
    std::fs::create_dir_all(node.parent().expect("its bus")).expect("a bus");
    std::fs::write(&node, b"").expect("a node");
    assert_eq!(machine.links(&found[0], true).err(), Some(Errno::NOTTY));
    // A device whose quirk resets it on its port: the reset is refused so.
    let mut xerox = found[0].clone();
    xerox.quirks.reset = atomos_usb::ippusb::quirks::Reset::Hard;
    assert_eq!(machine.links(&xerox, true).err(), Some(Errno::NOTTY));
    let own = Machine::own();
    assert!(format!("{own:?}").contains("/dev/bus/usb"));
    assert!(Path::new(usb::SYSFS).is_absolute());
}

// Requirement: a scanner's id names the device wherever it is plugged --
// by its serial number, or its port where it gives none -- and its name is
// its make and model. Technique: equivalence partitions.
#[test]
fn a_scanner_s_id_and_name_are_made_of_what_names_the_device() {
    let mut with_serial = lide_400();
    with_serial.serial = Some("KM0123".to_owned());
    let mut moved = with_serial.clone();
    moved.port = "2-4".to_owned();
    moved.number = 9;
    let ids = |listed: &[attached::Attached]| {
        usb::scanners(listed)
            .into_iter()
            .map(|attached| attached.id)
            .collect::<Vec<_>>()
    };
    let by_serial = ids(&[with_serial, moved]);
    assert_eq!(
        by_serial[0], by_serial[1],
        "the same device on another port"
    );
    let mut elsewhere = lide_400();
    elsewhere.port = "2-4".to_owned();
    let by_port = ids(&[lide_400(), elsewhere]);
    assert_ne!(by_port[0], by_port[1], "two devices without serial numbers");
    assert!(
        by_port
            .iter()
            .all(|id| id.len() == 4 + 32 && id.starts_with("usb:"))
    );
    // Framed (CONTRIBUTING §13): its parts each a field, the domain first.
    let framed = atomos_cryptography::digest::framed(
        usb::ID_DOMAIN,
        &[
            &0x04a9_u16.to_be_bytes(),
            &0x1912_u16.to_be_bytes(),
            b"serial",
            b"KM0123",
        ],
    );
    assert_eq!(
        by_serial[0],
        format!("usb:{}", atomos_hexadecimal::encode(&framed[..16]))
    );
    // No strings: named by its ids.
    let mut nameless = lide_400();
    nameless.manufacturer = None;
    nameless.product = None;
    assert_eq!(usb::scanners(&[nameless])[0].name, "USB 04a9:1912");
    // Unconfigured, of no such configuration, or without IPP over USB: none.
    let mut unconfigured = lide_400();
    unconfigured.configuration = None;
    let mut other = lide_400();
    other.configuration = Some(2);
    let mut vendor_only = lide_400();
    vendor_only.device.configurations[0].settings.truncate(1);
    assert_eq!(usb::scanners(&[unconfigured, other, vendor_only]), []);
}

// Requirement: a claim or a reset that fails fails the links, said as its
// error number. Technique: partition of linked's steps.
#[test]
fn a_claim_or_a_reset_that_fails_fails_the_links() {
    let attached = usb::scanners(&[lide_400()]).pop().expect("the LiDE 400");
    let claimed = usb::linked::<Interface>(&attached, true, || Ok(()), |_| Err(Errno::BUSY));
    assert_eq!(claimed.err(), Some(Errno::BUSY));
    let mut hard = attached.clone();
    hard.quirks.reset = atomos_usb::ippusb::quirks::Reset::Hard;
    let reset = usb::linked::<Interface>(&hard, true, || Err(Errno::NODEV), |_| Err(Errno::BUSY));
    assert_eq!(reset.err(), Some(Errno::NODEV));
    // After a plug's first call, its device is not reset again.
    let later = usb::linked::<Interface>(&hard, false, || Err(Errno::NODEV), |_| Err(Errno::BUSY));
    assert_eq!(later.err(), Some(Errno::BUSY));
    let (bus, interfaces) = Bus::attached(2, UsbFaults::default());
    let _scanner = Scanner::over_usb(Device::lide_400(), Faults::default(), &bus);
    bus.unplug();
    let mut soft = attached;
    soft.quirks.reset = atomos_usb::ippusb::quirks::Reset::Soft;
    let soft_reset = usb::linked(
        &soft,
        true,
        || Ok(()),
        |interface| Ok(interfaces[usize::from(interface.number) - 1].clone()),
    );
    assert_eq!(soft_reset.err(), Some(Errno::NODEV));
    let not_again = usb::linked(
        &soft,
        false,
        || Ok(()),
        |interface| Ok(interfaces[usize::from(interface.number) - 1].clone()),
    );
    let mut not_again = not_again.expect("claimed");
    assert_eq!(not_again.len(), 2);
    // A link's soft reset is its channel's, its device's end said so.
    assert_eq!(
        not_again[0].reset(None).map_err(|error| error.kind()),
        Err(std::io::ErrorKind::NotConnected)
    );
    let nothing = usb::Nothing;
    assert_eq!(nothing.attached(), Listed::default());
    // What the service knows of USB says itself, never a device's bytes.
    let journal: atomos_scand::usb_scanners::Journal =
        Arc::new(Mutex::new(Box::new(std::io::sink())));
    let scanners = atomos_scand::usb_scanners::UsbScanners::new(Box::new(usb::Nothing), journal);
    assert_eq!(scanners.heard(), []);
    assert!(
        format!("{scanners:?}").starts_with("UsbScanners { known: Known { said: {}, asking: {}"),
        "{scanners:?}"
    );
    assert_eq!(
        nothing.links(&soft_attached(), true).err(),
        Some(Errno::NODEV)
    );
}

fn soft_attached() -> Attached {
    usb::scanners(&[lide_400()]).pop().expect("the LiDE 400")
}
