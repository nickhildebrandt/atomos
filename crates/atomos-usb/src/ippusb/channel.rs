// SPDX-License-Identifier: Apache-2.0

//! One IPP-over-USB interface as a channel one HTTP exchange at a time
//! crosses: what it is sent goes to its bulk endpoint out, what it
//! receives comes from its bulk endpoint in, and its soft reset ends
//! whatever exchange the device is in.
//!
//! - **Whole packets asked.** A bulk transfer from the device is asked for
//!   a whole number of the endpoint's packets: a device that sends a full
//!   packet into a shorter buffer overflows it, and the kernel fails the
//!   transfer (`EOVERFLOW`) with its bytes lost. Where the caller wants
//!   fewer, the rest is kept and handed over at the next receive.
//! - **A packet of no bytes is waited past.** A device with nothing to say
//!   yet may end a transfer with a packet of no bytes; the channel asks
//!   again after a pause that grows from 10 ms by a quarter each time to a
//!   second at most, as ipp-usb does, until bytes come or the time runs
//!   out.
//! - **A device gone is said as gone.** usbfs answers `ENODEV` -- or
//!   `ESHUTDOWN` from a host controller that died -- at once, a transfer
//!   in flight included; the channel says it as
//!   [`std::io::ErrorKind::NotConnected`], and a time run out as
//!   [`std::io::ErrorKind::TimedOut`]: never the one for the other (SC-7).
//!
//! The transfers themselves are a [`Pipe`]'s: usbfs's on a machine
//! ([`crate::device::Claimed`]), a test's in a test.

use std::io::ErrorKind;
use std::time::{Duration, Instant};

use atomos_monotonic::{Deadline, Monotonic};
use atomos_syscall_process::Errno;

/// How much is asked of the device at once, at most: ipp-usb's 16 KiB.
pub const RECEIVED: usize = 16 * 1024;

/// The first pause after a packet of no bytes.
const FIRST_PAUSE: Duration = Duration::from_millis(10);

/// The longest pause after a packet of no bytes.
const LONGEST_PAUSE: Duration = Duration::from_secs(1);

/// How long a transfer may take where the caller names no deadline: the
/// longest usbfs bounds, some 24 days, as `atomos-syscall` holds every
/// timeout to it -- never no bound at all.
const UNBOUNDED: Duration = Duration::from_millis(atomos_syscall::usb::MOST_MILLISECONDS as u64);

/// The transfers of one interface.
pub trait Pipe: Send {
    /// A bulk transfer from the device into `buffer`, a whole number of
    /// packets long, within `timeout`: how many bytes came.
    ///
    /// # Errors
    ///
    /// The error number usbfs answered.
    fn receive(&mut self, buffer: &mut [u8], timeout: Duration) -> Result<usize, Errno>;

    /// A bulk transfer of `bytes` to the device within `timeout`: how many
    /// were taken.
    ///
    /// # Errors
    ///
    /// The error number usbfs answered.
    fn send(&mut self, bytes: &[u8], timeout: Duration) -> Result<usize, Errno>;

    /// The interface's soft reset, the printer class's `SOFT_RESET`, within
    /// `timeout`.
    ///
    /// # Errors
    ///
    /// The error number usbfs answered.
    fn reset(&mut self, timeout: Duration) -> Result<(), Errno>;
}

/// An interface's pipe, with what it received and has not handed over.
#[derive(Debug)]
pub struct Channel<P> {
    pipe: P,
    packet: usize,
    received: Vec<u8>,
    kept: std::ops::Range<usize>,
}

/// `errno` said as what it means to a channel.
fn said(errno: Errno) -> std::io::Error {
    match errno {
        Errno::NODEV | Errno::SHUTDOWN => {
            std::io::Error::new(ErrorKind::NotConnected, "the device is no longer attached")
        }
        Errno::TIMEDOUT => {
            std::io::Error::new(ErrorKind::TimedOut, "the device sent nothing in time")
        }
        other => std::io::Error::from_raw_os_error(other.raw_os_error()),
    }
}

/// What is left before `deadline`, an instant of the machine's clock, where
/// one is named; a time run out where it passed.
fn left(deadline: Option<Instant>) -> Result<Duration, std::io::Error> {
    let Some(at) = deadline else {
        return Ok(UNBOUNDED);
    };
    // Read once, so that the time judged is the time handed over.
    let left = Deadline::at(&Monotonic, at).left();
    if left.is_zero() {
        return Err(said(Errno::TIMEDOUT));
    }
    Ok(left)
}

impl<P: Pipe> Channel<P> {
    /// The channel over `pipe`, whose endpoint in sends packets of at most
    /// `packet` bytes -- one at the least.
    #[must_use]
    pub fn new(pipe: P, packet: u16) -> Self {
        let packet = usize::from(packet.max(1));
        Self {
            pipe,
            packet,
            received: vec![0; RECEIVED.div_ceil(packet) * packet],
            kept: 0..0,
        }
    }

    /// `bytes`, all of them, sent by `deadline`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::NotConnected`] where the device went,
    /// [`ErrorKind::TimedOut`] where it took too little in time,
    /// [`ErrorKind::WriteZero`] where a transfer took none of them, and any
    /// other error usbfs answered.
    pub fn send(
        &mut self,
        mut bytes: &[u8],
        deadline: Option<Instant>,
    ) -> Result<(), std::io::Error> {
        while !bytes.is_empty() {
            let taken = self.pipe.send(bytes, left(deadline)?).map_err(said)?;
            if taken == 0 {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "the device took none of the bytes sent",
                ));
            }
            bytes = &bytes[taken.min(bytes.len())..];
        }
        Ok(())
    }

    /// At least one byte received into `buffer`, at most its length, by
    /// `deadline`; what was received before and not handed over first.
    ///
    /// # Errors
    ///
    /// As [`Channel::send`].
    pub fn receive(
        &mut self,
        buffer: &mut [u8],
        deadline: Option<Instant>,
    ) -> Result<usize, std::io::Error> {
        if self.kept.is_empty() {
            let asked = buffer.len().clamp(1, RECEIVED).div_ceil(self.packet) * self.packet;
            let mut pause = FIRST_PAUSE;
            loop {
                let came = self
                    .pipe
                    .receive(&mut self.received[..asked], left(deadline)?)
                    .map_err(said)?;
                if came > 0 {
                    self.kept = 0..came.min(asked);
                    break;
                }
                #[expect(
                    clippy::disallowed_methods,
                    reason = "remote backoff: ipp-usb's backoff after a packet of no bytes: a device with nothing to say answers with an empty packet, never an event, so the channel asks again after a growing pause, as ipp-usb does"
                )]
                std::thread::sleep(pause.min(left(deadline)?));
                pause = (pause + pause / 4).min(LONGEST_PAUSE);
            }
        }
        let handed = buffer.len().min(self.kept.len());
        buffer[..handed].copy_from_slice(&self.received[self.kept.start..self.kept.start + handed]);
        self.kept.start += handed;
        Ok(handed)
    }

    /// The interface reset by `deadline` -- the printer class's
    /// `SOFT_RESET` -- and what it received before let go.
    ///
    /// # Errors
    ///
    /// As [`Channel::send`].
    pub fn reset(&mut self, deadline: Option<Instant>) -> Result<(), std::io::Error> {
        self.kept = 0..0;
        self.pipe.reset(left(deadline)?).map_err(said)
    }
}
