// SPDX-License-Identifier: Apache-2.0

//! One interface of IPP over USB as a channel (roadmap M22.95; SC-7,
//! SC-8): whole packets asked, the surplus kept, packets of no bytes
//! waited past, a device gone said as gone and never as a time run out.
//!
//! The oracle is a pipe that behaves as usbfs does with a device behind
//! it, scripted transfer by transfer: a transfer asked at a length that is
//! no whole number of packets, with more waiting, overflows (`EOVERFLOW`),
//! as the kernel answers a device's full packet into a shorter buffer.

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atomos_syscall_process::Errno;
use atomos_usb::ippusb::channel::{Channel, Pipe, RECEIVED};
use proptest::prelude::*;

/// What a scripted transfer from the device comes to.
#[derive(Debug, Clone)]
enum Came {
    Bytes(Vec<u8>),
    Failed(Errno),
}

/// A pipe of 512-byte packets, its transfers from the device scripted,
/// and what was asked of it kept.
#[derive(Debug, Clone, Default)]
struct Scripted {
    from_device: Arc<Mutex<VecDeque<Came>>>,
    asked: Arc<Mutex<Vec<usize>>>,
    timeouts: Arc<Mutex<Vec<Duration>>>,
    sent: Arc<Mutex<Vec<u8>>>,
    taken_at_once: Option<usize>,
    sending_fails: Option<Errno>,
    resets: Arc<Mutex<usize>>,
}

const PACKET: usize = 512;

impl Pipe for Scripted {
    fn receive(&mut self, buffer: &mut [u8], timeout: Duration) -> Result<usize, Errno> {
        self.asked.lock().expect("asked").push(buffer.len());
        self.timeouts.lock().expect("timeouts").push(timeout);
        let next = self.from_device.lock().expect("script").pop_front();
        match next {
            None => Err(Errno::TIMEDOUT),
            Some(Came::Failed(errno)) => Err(errno),
            Some(Came::Bytes(bytes)) => {
                if !buffer.len().is_multiple_of(PACKET) && bytes.len() > buffer.len() {
                    return Err(Errno::OVERFLOW);
                }
                let taken = bytes.len().min(buffer.len());
                buffer[..taken].copy_from_slice(&bytes[..taken]);
                // What the device has not sent yet comes in the next
                // transfer.
                if taken < bytes.len() {
                    self.from_device
                        .lock()
                        .expect("script")
                        .push_front(Came::Bytes(bytes[taken..].to_vec()));
                }
                Ok(taken)
            }
        }
    }

    fn send(&mut self, bytes: &[u8], _: Duration) -> Result<usize, Errno> {
        if let Some(errno) = self.sending_fails {
            return Err(errno);
        }
        let taken = self.taken_at_once.unwrap_or(bytes.len()).min(bytes.len());
        self.sent
            .lock()
            .expect("sent")
            .extend_from_slice(&bytes[..taken]);
        Ok(taken)
    }

    fn reset(&mut self, timeout: Duration) -> Result<(), Errno> {
        *self.resets.lock().expect("resets") += 1;
        self.timeouts.lock().expect("timeouts").push(timeout);
        Ok(())
    }
}

fn scripted(transfers: Vec<Came>) -> Scripted {
    Scripted {
        from_device: Arc::new(Mutex::new(transfers.into())),
        ..Scripted::default()
    }
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

// Requirement: a transfer from the device is a whole number of its
// packets, the surplus kept for the next receive (USB 2.0 5.8.3: a full
// packet into a shorter buffer is babble). Technique: boundary -- a
// caller's buffer of one byte, of one under a packet, of a packet and of
// one over; oracle: the scripted pipe overflows on any other length.
#[test]
fn whole_packets_are_asked_and_what_the_caller_did_not_take_comes_next() {
    let answer: Vec<u8> = (0..1500_u32).map(|index| (index % 251) as u8).collect();
    let pipe = scripted(vec![Came::Bytes(answer.clone())]);
    let mut channel = Channel::new(pipe.clone(), 512);
    let mut received = Vec::new();
    for wanted in [1, 511, 512, 513] {
        let mut buffer = vec![0; wanted];
        let came = channel
            .receive(&mut buffer, Some(soon()))
            .expect("received");
        received.extend_from_slice(&buffer[..came]);
    }
    assert_eq!(received, answer);
    assert_eq!(
        *pipe.asked.lock().expect("asked"),
        [512, 512, 1024],
        "whole packets asked; the 511 after the first byte came from what was kept"
    );
    // More than RECEIVED is asked as RECEIVED at most.
    let pipe = scripted(vec![Came::Bytes(vec![7; 100])]);
    let mut channel = Channel::new(pipe.clone(), 512);
    let mut buffer = vec![0; RECEIVED * 4];
    assert_eq!(channel.receive(&mut buffer, None).expect("received"), 100);
    assert_eq!(*pipe.asked.lock().expect("asked"), [RECEIVED]);
    assert!(
        pipe.timeouts.lock().expect("timeouts")[0] >= Duration::from_secs(3600),
        "no deadline is a long bound, never none"
    );
    // An endpoint said to have packets of no bytes asks whole bytes.
    let pipe = scripted(vec![Came::Bytes(vec![1; 3])]);
    let mut channel = Channel::new(pipe.clone(), 0);
    assert_eq!(
        channel
            .receive(&mut [0; 3], Some(soon()))
            .expect("received"),
        3
    );
    assert_eq!(*pipe.asked.lock().expect("asked"), [3]);
}

// Requirement: a packet of no bytes is waited past (ipp-usb's backoff from
// 10 ms). Technique: state transition; oracle: the bytes after the empty
// packets, and the time it took at least the first pauses.
#[test]
fn packets_of_no_bytes_are_waited_past_until_bytes_come() {
    let pipe = scripted(vec![
        Came::Bytes(Vec::new()),
        Came::Bytes(Vec::new()),
        Came::Bytes(b"HTTP/1.1 200".to_vec()),
    ]);
    let mut channel = Channel::new(pipe.clone(), 512);
    let began = Instant::now();
    let mut buffer = [0; 64];
    let came = channel
        .receive(&mut buffer, Some(soon()))
        .expect("received");
    assert_eq!(&buffer[..came], b"HTTP/1.1 200");
    assert!(began.elapsed() >= Duration::from_millis(10 + 12));
    assert_eq!(pipe.asked.lock().expect("asked").len(), 3);
    // Empty packets until the deadline: a time run out.
    let pipe = scripted(vec![Came::Bytes(Vec::new()); 1000]);
    let mut channel = Channel::new(pipe, 512);
    let error = channel
        .receive(
            &mut buffer,
            Some(Instant::now() + Duration::from_millis(50)),
        )
        .expect_err("timed out");
    assert_eq!(error.kind(), ErrorKind::TimedOut);
}

// Requirement: SC-7 -- a device gone is said as gone, never as a time run
// out, and a time run out never as gone; a send the device takes nothing
// of ends. Technique: partition of usbfs's answers; oracle: devio.c's
// error numbers.
#[test]
fn a_device_gone_and_a_time_run_out_are_never_one_for_the_other() {
    let kind = |errno: Errno| {
        let mut channel = Channel::new(scripted(vec![Came::Failed(errno)]), 512);
        channel
            .receive(&mut [0; 512], Some(soon()))
            .expect_err("failed")
            .kind()
    };
    assert_eq!(kind(Errno::NODEV), ErrorKind::NotConnected);
    assert_eq!(kind(Errno::SHUTDOWN), ErrorKind::NotConnected);
    assert_eq!(kind(Errno::TIMEDOUT), ErrorKind::TimedOut);
    let mut channel = Channel::new(scripted(vec![Came::Failed(Errno::PIPE)]), 512);
    let stalled = channel
        .receive(&mut [0; 512], Some(soon()))
        .expect_err("stalled");
    assert_eq!(stalled.raw_os_error(), Some(Errno::PIPE.raw_os_error()));
    // A deadline that passed is a time run out before anything is asked.
    let pipe = scripted(vec![Came::Bytes(vec![1])]);
    let mut channel = Channel::new(pipe.clone(), 512);
    let error = channel
        .receive(&mut [0; 512], Some(Instant::now()))
        .expect_err("passed");
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert!(pipe.asked.lock().expect("asked").is_empty());
    let error = channel
        .send(b"x", Some(Instant::now()))
        .expect_err("passed");
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    let mut gone = Scripted {
        sending_fails: Some(Errno::NODEV),
        ..Scripted::default()
    };
    gone.taken_at_once = None;
    let error = Channel::new(gone, 512)
        .send(b"GET / HTTP/1.1\r\n\r\n", Some(soon()))
        .expect_err("gone");
    assert_eq!(error.kind(), ErrorKind::NotConnected);
    // A transfer that took nothing ends the send rather than being made
    // again for ever.
    let none_taken = Scripted {
        taken_at_once: Some(0),
        ..Scripted::default()
    };
    let error = Channel::new(none_taken.clone(), 512)
        .send(b"GET / HTTP/1.1\r\n\r\n", None)
        .expect_err("nothing taken");
    assert_eq!(error.kind(), ErrorKind::WriteZero);
    assert!(none_taken.sent.lock().expect("sent").is_empty());
}

// Requirement: a reset lets go of what was kept, and the pipe's soft reset
// is made within what is left of its deadline -- SC-8's two seconds for a
// device to be usable again are shared by the drain and the reset -- and
// not at all past it. Technique: state transition, and a deadline passed;
// oracle: the bytes received after it, the resets the pipe counted and
// the timeout it was handed.
#[test]
fn a_reset_lets_go_of_what_was_received_and_resets_the_interface() {
    let pipe = scripted(vec![
        Came::Bytes(b"stale bytes".to_vec()),
        Came::Bytes(b"fresh".to_vec()),
    ]);
    let mut channel = Channel::new(pipe.clone(), 512);
    let mut buffer = [0; 5];
    channel
        .receive(&mut buffer, Some(soon()))
        .expect("received");
    assert_eq!(&buffer, b"stale");
    let deadline = soon();
    channel.reset(Some(deadline)).expect("reset");
    assert_eq!(*pipe.resets.lock().expect("resets"), 1);
    let handed = *pipe.timeouts.lock().expect("timeouts").last().expect("one");
    assert!(
        handed <= Duration::from_secs(5) && !handed.is_zero(),
        "{handed:?}"
    );
    let came = channel
        .receive(&mut buffer, Some(soon()))
        .expect("received");
    assert_eq!(&buffer[..came], b"fresh");
    // A deadline passed: no reset asked, a time run out.
    let error = channel.reset(Some(Instant::now())).expect_err("too late");
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert_eq!(*pipe.resets.lock().expect("resets"), 1);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    // Requirement: all of what is sent goes, however little the device
    // takes at once. Technique: property; oracle: the bytes the pipe saw.
    #[test]
    fn all_of_what_is_sent_goes_however_little_is_taken_at_once(
        bytes in prop::collection::vec(any::<u8>(), 0..4096),
        at_once in 1_usize..700,
    ) {
        let pipe = Scripted { taken_at_once: Some(at_once), ..Scripted::default() };
        let mut channel = Channel::new(pipe.clone(), 512);
        channel.send(&bytes, Some(soon())).expect("sent");
        prop_assert_eq!(&*pipe.sent.lock().expect("sent"), &bytes);
    }

    // Requirement: whatever lengths a caller asks, the bytes come in order,
    // whole, and no transfer overflows. Technique: property (metamorphic:
    // any partition of the caller's reads yields the same bytes); oracle:
    // relation, the bytes the device sent.
    #[test]
    fn any_reads_receive_the_device_s_bytes_in_order(
        transfers in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..2000), 1..6),
        wanted in prop::collection::vec(1_usize..3000, 1..40),
    ) {
        let whole: Vec<u8> = transfers.concat();
        let pipe = scripted(transfers.into_iter().map(Came::Bytes).collect());
        let mut channel = Channel::new(pipe, 512);
        let mut received = Vec::new();
        let mut asks = wanted.iter().cycle();
        while received.len() < whole.len() {
            let mut buffer = vec![0; *asks.next().expect("cycled")];
            let came = channel.receive(&mut buffer, Some(soon())).expect("received");
            received.extend_from_slice(&buffer[..came]);
        }
        prop_assert_eq!(received, whole);
    }
}
