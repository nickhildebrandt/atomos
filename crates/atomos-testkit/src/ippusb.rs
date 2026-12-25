// SPDX-License-Identifier: Apache-2.0

//! An eSCL scanner on IPP over USB, in a test's own process (roadmap
//! M22.95): the [`crate::escl`] simulator's device, with every fault it
//! has, served over a pair of in-memory interfaces -- or as many as a test
//! asks -- each a USB interface's two bulk endpoints as the kernel's usbfs
//! hands them to a program ([`Interface`], an `atomos-usb` pipe).
//!
//! What a USB interface does that a socket does not, it does too:
//!
//! - each answer the device writes is one transfer of its own, sent in
//!   full packets and a short one where its length is no whole number of
//!   packets -- none where it is, as devices that send no packet of no
//!   bytes after a full one do;
//! - a transfer from the device ends where the program's buffer is full
//!   or at a short packet, and nowhere else: one asked past an answer that
//!   ended in a full packet waits for the next, and what it received is
//!   lost where its time runs out first, as usbfs's `proc_bulk` loses it;
//! - a transfer asked for a length that is no whole number of packets
//!   overflows (`EOVERFLOW`) where a full packet comes into less room, and
//!   loses what it held and the packet;
//!
//! and, as [`UsbFaults`] switches it on:
//!
//! - packets of no bytes before the first transfer's bytes;
//! - stray bytes after each answer, as the owner's `LiDE 400` sends them
//!   (scan.md section 9);
//! - bytes left waiting on each interface from an earlier host, which only
//!   a reset -- the interface's soft reset or the device's -- clears;
//! - interfaces that never answer;
//! - the device unplugged ([`Bus::unplug`]): every transfer, one in flight
//!   among them, answers `ENODEV` at once, as usbfs does.
//!
//! An interface's exchange is the simulator's connection: a soft reset ends
//! it, what was on its way either way let go, and the device reads the
//! next request as a new one; a page held in flight whose job is cancelled
//! is sent to its end, as a device ends an answer it can no longer hold
//! back. Nothing ever closes an interface.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use atomos_syscall_process::Errno;
use atomos_usb::ippusb::channel::Pipe;

use crate::escl::{Device, Faults, Scanner};
use crate::http_device::{self, Answering, Ending};

/// The longest packet of each interface's endpoint in: a high-speed bulk
/// endpoint's, as the `LiDE 400`'s.
pub const PACKET: usize = 512;

/// What goes wrong on the bus, as devices show it: nothing, by default.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UsbFaults {
    /// How many of the interfaces answer, the first first; all where none
    /// is said.
    pub answering: Option<usize>,
    /// How many packets of no bytes come before the first transfer's bytes,
    /// on each interface.
    pub zero_length_packets: u32,
    /// What each answer is followed by on its interface, as no part of it.
    pub stray_after_answer: Vec<u8>,
    /// What waits on each interface from an earlier host until the
    /// interface or the device is reset.
    pub left_waiting: Vec<u8>,
}

/// One interface's two directions, and its exchange.
#[derive(Debug, Default)]
struct Wires {
    to_device: VecDeque<u8>,
    /// The device's transfers on their way, the first perhaps begun.
    to_host: VecDeque<Vec<u8>>,
    /// Counted up as the interface is reset: a device's read and write of
    /// an earlier exchange end.
    exchange: u64,
    /// Whether the device let go of the answer it held: its read of the
    /// exchange ends, and what it sends after still goes.
    let_go: bool,
    zero_length_packets: u32,
    soft_resets: usize,
}

/// The bus's state.
#[derive(Debug)]
struct State {
    attached: bool,
    stopped: bool,
    interfaces: Vec<Wires>,
    hard_resets: usize,
    faults: UsbFaults,
}

/// A simulated device's bus: its interfaces, whether it is attached, and
/// what was asked of it.
#[derive(Debug)]
pub struct Bus {
    state: Mutex<State>,
    changed: Condvar,
}

impl Bus {
    /// The bus's state, whoever held it last and panicked.
    fn locked(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many of its interfaces answer.
    pub(crate) fn answering(&self) -> usize {
        let state = self.locked();
        state
            .faults
            .answering
            .unwrap_or(state.interfaces.len())
            .min(state.interfaces.len())
    }

    /// The device unplugged: every transfer from now on, and every one in
    /// flight, answers `ENODEV`.
    pub fn unplug(&self) {
        self.locked().attached = false;
        self.changed.notify_all();
    }

    /// How many times interface `index` was soft-reset.
    #[must_use]
    pub fn soft_resets(&self, index: usize) -> usize {
        self.locked().interfaces[index].soft_resets
    }

    /// How many times the device was reset on its port.
    #[must_use]
    pub fn hard_resets(&self) -> usize {
        self.locked().hard_resets
    }

    /// The device reset on its port: every interface's bytes, both ways,
    /// let go, and every exchange ended.
    ///
    /// # Errors
    ///
    /// `ENODEV` where it was unplugged.
    pub fn reset(&self) -> Result<(), Errno> {
        let mut state = self.locked();
        if !state.attached {
            return Err(Errno::NODEV);
        }
        state.hard_resets += 1;
        for wires in &mut state.interfaces {
            wires.to_device.clear();
            wires.to_host.clear();
            wires.exchange += 1;
        }
        drop(state);
        self.changed.notify_all();
        Ok(())
    }

    /// The answer the device holds on interface `index` let go: its read
    /// of the exchange ends, and it sends what is left of the answer.
    pub(crate) fn end_exchange(&self, index: usize) {
        self.locked().interfaces[index].let_go = true;
        self.changed.notify_all();
    }

    /// The simulator stopped: every read on the device's side ends.
    pub(crate) fn stop(&self) {
        self.locked().stopped = true;
        self.changed.notify_all();
    }
}

/// `device` on IPP over USB with `interfaces` interfaces, `faults` and
/// `usb` switched on: the scanner -- whose base is `http://localhost/eSCL`
/// -- its bus, and each interface as a program's pipe.
///
/// # Panics
///
/// Never for any argument; a thread that cannot be made panics, as
/// `std::thread::spawn` does.
#[must_use]
pub fn start(
    device: Device,
    faults: Faults,
    interfaces: usize,
    usb: UsbFaults,
) -> (Scanner, Arc<Bus>, Vec<Interface>) {
    let bus = Arc::new(Bus {
        state: Mutex::new(State {
            attached: true,
            stopped: false,
            interfaces: (0..interfaces)
                .map(|_| Wires {
                    to_host: transfers(&usb.left_waiting).into_iter().collect(),
                    zero_length_packets: usb.zero_length_packets,
                    ..Wires::default()
                })
                .collect(),
            hard_resets: 0,
            faults: usb,
        }),
        changed: Condvar::new(),
    });
    let scanner = Scanner::over_usb(device, faults, &bus);
    let ends = (0..interfaces)
        .map(|index| Interface {
            bus: Arc::clone(&bus),
            index,
        })
        .collect();
    (scanner, bus, ends)
}

/// Interface `index` of `bus` served by the simulator until it stops or
/// the device is unplugged, one exchange after another.
pub(crate) fn served<S>(
    bus: &Arc<Bus>,
    index: usize,
    (shared, changed): http_device::Shared<'_, S>,
    answering: Answering<S>,
) {
    loop {
        let exchange = {
            let state = bus.locked();
            if state.stopped || !state.attached {
                return;
            }
            state.interfaces[index].exchange
        };
        let number = http_device::locked(shared).opened(Ending::Interface(Arc::clone(bus), index));
        let end = DeviceEnd {
            bus: Arc::clone(bus),
            index,
            exchange,
        };
        http_device::exchanged(end, (shared, changed), (number, true), answering);
        http_device::locked(shared).closed(number);
    }
}

/// The device's side of one interface, for one exchange.
struct DeviceEnd {
    bus: Arc<Bus>,
    index: usize,
    exchange: u64,
}

impl Read for DeviceEnd {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let mut state = self.bus.locked();
        loop {
            let wires = &mut state.interfaces[self.index];
            if wires.exchange != self.exchange || std::mem::take(&mut wires.let_go) {
                return Ok(0);
            }
            if !wires.to_device.is_empty() {
                let taken = buffer.len().min(wires.to_device.len());
                for (to, from) in buffer.iter_mut().zip(wires.to_device.drain(..taken)) {
                    *to = from;
                }
                return Ok(taken);
            }
            if state.stopped || !state.attached {
                return Ok(0);
            }
            state = self
                .bus
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

impl Write for DeviceEnd {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut state = self.bus.locked();
        let stray = state.faults.stray_after_answer.clone();
        let (attached, stopped) = (state.attached, state.stopped);
        let wires = &mut state.interfaces[self.index];
        if wires.exchange != self.exchange || !attached || stopped {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        wires.to_host.extend(transfers(bytes));
        wires.to_host.extend(transfers(&stray));
        drop(state);
        self.bus.changed.notify_all();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `bytes` written by the device: one transfer, where there are any.
fn transfers(bytes: &[u8]) -> Option<Vec<u8>> {
    (!bytes.is_empty()).then(|| bytes.to_vec())
}

/// Where a program's transfer from the device stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transfer {
    /// Ended with this many bytes: its buffer full, or a short packet.
    Done(usize),
    /// A full packet came into less room: this many bytes lost, the packet
    /// among them.
    Overflowed(usize),
    /// Still waiting, holding this many bytes of full packets.
    Waiting(usize),
}

/// A transfer of a buffer of `room` bytes over the device's transfers
/// `waiting`, as the host controller fills it packet by packet.
fn transfer(waiting: &VecDeque<Vec<u8>>, room: usize) -> Transfer {
    let mut held = 0;
    for sent in waiting {
        for packet in sent.chunks(PACKET) {
            if held == room {
                return Transfer::Done(held);
            }
            if held + packet.len() > room {
                return Transfer::Overflowed(held + packet.len());
            }
            held += packet.len();
            if packet.len() < PACKET {
                return Transfer::Done(held);
            }
        }
    }
    if held == room && room > 0 {
        return Transfer::Done(held);
    }
    Transfer::Waiting(held)
}

/// The first `count` bytes of `waiting` taken off.
fn taken(waiting: &mut VecDeque<Vec<u8>>, mut count: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(count);
    while count > 0
        && let Some(first) = waiting.front_mut()
    {
        let part = count.min(first.len());
        out.extend(first.drain(..part));
        count -= part;
        if first.is_empty() {
            waiting.pop_front();
        }
    }
    out
}

/// One interface of a simulated device, as a program's pipe to it.
#[derive(Debug, Clone)]
pub struct Interface {
    bus: Arc<Bus>,
    index: usize,
}

impl Pipe for Interface {
    #[expect(
        clippy::disallowed_methods,
        reason = "a transfer waits as long as the program under test asked of its pipe, as the kernel's does: the code's own bound, not the test's"
    )]
    fn receive(&mut self, buffer: &mut [u8], timeout: Duration) -> Result<usize, Errno> {
        let until = Instant::now() + timeout;
        let mut state = self.bus.locked();
        loop {
            if !state.attached {
                return Err(Errno::NODEV);
            }
            let wires = &mut state.interfaces[self.index];
            if wires.zero_length_packets > 0 {
                wires.zero_length_packets -= 1;
                return Ok(0);
            }
            let left = until.saturating_duration_since(Instant::now());
            match transfer(&wires.to_host, buffer.len()) {
                Transfer::Done(came) => {
                    let came = taken(&mut wires.to_host, came);
                    buffer[..came.len()].copy_from_slice(&came);
                    return Ok(came.len());
                }
                Transfer::Overflowed(lost) => {
                    taken(&mut wires.to_host, lost);
                    return Err(Errno::OVERFLOW);
                }
                Transfer::Waiting(held) if left.is_zero() => {
                    taken(&mut wires.to_host, held);
                    return Err(Errno::TIMEDOUT);
                }
                Transfer::Waiting(_) => {}
            }
            state = self
                .bus
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn send(&mut self, bytes: &[u8], _: Duration) -> Result<usize, Errno> {
        let mut state = self.bus.locked();
        if !state.attached {
            return Err(Errno::NODEV);
        }
        state.interfaces[self.index].to_device.extend(bytes);
        drop(state);
        self.bus.changed.notify_all();
        Ok(bytes.len())
    }

    /// Answered at once, whatever its timeout, as a device that takes its
    /// soft reset does.
    fn reset(&mut self, _: Duration) -> Result<(), Errno> {
        let mut state = self.bus.locked();
        if !state.attached {
            return Err(Errno::NODEV);
        }
        let wires = &mut state.interfaces[self.index];
        wires.to_device.clear();
        wires.to_host.clear();
        wires.exchange += 1;
        wires.soft_resets += 1;
        drop(state);
        self.bus.changed.notify_all();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::time::Duration;

    use atomos_syscall_process::Errno;
    use atomos_usb::ippusb::channel::Pipe as _;

    use super::{PACKET, Transfer, UsbFaults, start, transfer};
    use crate::escl::{Device, Faults};
    use crate::timeout::Timeout;

    const REQUEST: &[u8] = b"GET /eSCL/ScannerCapabilities HTTP/1.1\r\nHost: localhost\r\n\r\n";

    // Requirement: the simulator's transfers end as a host controller ends
    // them (USB 2.0 5.8.3: a bulk transfer ends at a full buffer or a short
    // packet; a packet larger than the room left is babble). Technique:
    // boundary -- room under, at and over a packet and a transfer, a
    // transfer that ends in a full packet, nothing waiting. Oracle:
    // specification.
    #[test]
    fn a_transfer_ends_at_a_full_buffer_or_a_short_packet_and_nowhere_else() {
        let waiting = |sizes: &[usize]| -> VecDeque<Vec<u8>> {
            sizes.iter().map(|size| vec![7; *size]).collect()
        };
        assert_eq!(transfer(&waiting(&[600]), PACKET), Transfer::Done(PACKET));
        assert_eq!(transfer(&waiting(&[600]), 2 * PACKET), Transfer::Done(600));
        assert_eq!(transfer(&waiting(&[50]), 100), Transfer::Done(50));
        assert_eq!(
            transfer(&waiting(&[PACKET]), 2 * PACKET),
            Transfer::Waiting(PACKET),
            "a transfer that ended in a full packet says nothing of its end"
        );
        assert_eq!(
            transfer(&waiting(&[PACKET, 100]), 2 * PACKET),
            Transfer::Done(PACKET + 100)
        );
        assert_eq!(
            transfer(&waiting(&[PACKET]), PACKET),
            Transfer::Done(PACKET)
        );
        assert_eq!(
            transfer(&waiting(&[2 * PACKET]), PACKET),
            Transfer::Done(PACKET)
        );
        assert_eq!(
            transfer(&waiting(&[600]), 100),
            Transfer::Overflowed(PACKET)
        );
        assert_eq!(transfer(&waiting(&[]), PACKET), Transfer::Waiting(0));
    }

    // Requirement: usbfs loses what a transfer received when its time runs
    // out (`proc_bulk`), so an answer that ends in a full packet, asked
    // past, is lost. Technique: boundary, an answer of exactly two packets
    // asked by two and by four. Oracle: specification, as the kernel.
    #[test]
    fn an_answer_ending_in_a_full_packet_asked_past_is_lost_when_the_time_runs_out() {
        let head = |length: usize| {
            format!(
                "HTTP/1.1 200 Said\r\nContent-Type: text/xml\r\nContent-Length: {length}\r\n\r\n"
            )
            .len()
        };
        let length = (1..2 * PACKET)
            .find(|length| head(*length) + length == 2 * PACKET)
            .expect("a length");
        let device = Device::lide_400().with_capabilities(&vec![b'x'; length]);
        let (_scanner, _bus, mut interfaces) =
            start(device, Faults::default(), 2, UsbFaults::default());
        for interface in &mut interfaces {
            assert_eq!(
                interface.send(REQUEST, Timeout::Answer.duration()),
                Ok(REQUEST.len())
            );
        }
        let mut buffer = vec![0; 4 * PACKET];
        // Asked by its two packets: whole.
        let deadline = std::time::Instant::now() + Timeout::Answer.duration();
        let mut came = 0;
        while came < 2 * PACKET && std::time::Instant::now() < deadline {
            came += interfaces[0]
                .receive(&mut buffer[came..2 * PACKET], Timeout::Answer.duration())
                .expect("received");
        }
        assert_eq!(came, 2 * PACKET);
        assert!(buffer.starts_with(b"HTTP/1.1 200 Said\r\n"));
        // Asked by four: nothing ends the transfer, and its bytes go with
        // its time.
        #[expect(
            clippy::disallowed_methods,
            reason = "the case's subject: a transfer's time run out, the bytes it held going with it"
        )]
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            interfaces[1].receive(&mut buffer, Duration::from_millis(200)),
            Err(Errno::TIMEDOUT)
        );
        assert_eq!(
            interfaces[1].receive(&mut buffer, Duration::from_millis(50)),
            Err(Errno::TIMEDOUT),
            "the answer was lost"
        );
    }

    // Requirement: a transfer at no whole number of packets overflows where
    // a full packet comes into less room, losing it, as usbfs answers it;
    // a whole packet takes its share. Technique: boundary, a packet and a
    // hundred bytes. Oracle: specification, usbfs's `EOVERFLOW`.
    #[test]
    fn a_transfer_at_no_whole_number_of_packets_overflows_as_usbfs_s_does() {
        let (scanner, _bus, mut interfaces) = start(
            Device::lide_400(),
            Faults::default(),
            1,
            UsbFaults::default(),
        );
        // Its base is the device's own server, as IPP over USB names it.
        assert_eq!(scanner.base(), "http://localhost/eSCL");
        let interface = &mut interfaces[0];
        assert_eq!(
            interface.send(REQUEST, Timeout::Answer.duration()),
            Ok(REQUEST.len())
        );
        let mut packet = vec![0; PACKET];
        let came = interface
            .receive(&mut packet, Timeout::Answer.duration())
            .expect("a packet");
        assert_eq!(came, PACKET);
        assert!(packet.starts_with(b"HTTP/1.1 200"));
        assert_eq!(
            interface.receive(&mut [0; 100], Timeout::Answer.duration()),
            Err(Errno::OVERFLOW)
        );
        // Nothing more waits once the rest is read: a time run out.
        while interface
            .receive(&mut vec![0; 4 * PACKET], Duration::from_millis(50))
            .is_ok()
        {}
        assert_eq!(
            interface.receive(&mut packet, Duration::from_millis(10)),
            Err(Errno::TIMEDOUT)
        );
    }

    // Requirement: SC-7 -- a device unplugged refuses every transfer and
    // reset with ENODEV; one reset on its port lets go of every
    // interface's bytes. Technique: state transition, reset then unplug.
    // Oracle: specification, usbfs's answers.
    #[test]
    fn a_device_unplugged_refuses_everything_and_one_reset_lets_go_of_every_byte() {
        let (_scanner, bus, mut interfaces) = start(
            Device::lide_400(),
            Faults::default(),
            2,
            UsbFaults {
                left_waiting: b"stale".to_vec(),
                ..UsbFaults::default()
            },
        );
        assert_eq!(bus.reset(), Ok(()));
        assert_eq!(bus.hard_resets(), 1);
        // The device's end of an interface flushes nothing it holds back.
        let mut end = super::DeviceEnd {
            bus: std::sync::Arc::clone(&bus),
            index: 0,
            exchange: 0,
        };
        assert!(std::io::Write::flush(&mut end).is_ok());
        assert_eq!(
            interfaces[1].receive(&mut [0; PACKET], Duration::from_millis(10)),
            Err(Errno::TIMEDOUT),
            "nothing left waiting"
        );
        bus.unplug();
        assert_eq!(bus.reset(), Err(Errno::NODEV));
        assert_eq!(
            interfaces[0].reset(Timeout::Answer.duration()),
            Err(Errno::NODEV)
        );
        assert_eq!(
            interfaces[0].send(REQUEST, Timeout::Answer.duration()),
            Err(Errno::NODEV)
        );
        assert_eq!(
            interfaces[0].receive(&mut [0; PACKET], Timeout::Answer.duration()),
            Err(Errno::NODEV)
        );
        assert_eq!(bus.soft_resets(0), 0);
    }
}
