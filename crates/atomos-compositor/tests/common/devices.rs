// SPDX-License-Identifier: GPL-3.0-or-later

//! Devices of the test's own, read as libinput is read: what a call of
//! their own brings -- the devices found when the seat is taken, the
//! releases of what was held when they are let go, the devices found again
//! -- waits in their queue, which their descriptor never signals, as
//! libinput's does not. The test reads back every call the session made of
//! them.

use std::cell::RefCell;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::rc::Rc;

use atomos_compositor::input::keyboard::Leds;
use atomos_compositor::input::tablet::Plugged;
use atomos_compositor::input::{Devices, Error, Event};
use atomos_journal::message::compositor::INPUT_DEVICE_TAKEN;
use atomos_journal::{Priority, Said};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;

/// One entry of the queue.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Queued {
    /// A device found, by its name: set, said and added once read -- as
    /// libinput adds it, its name the node's the session took
    /// ([`Devices::take_taken`]).
    Found(&'static str),
    /// An event of a device.
    Event(Event),
}

/// What the devices hold and were asked.
#[derive(Debug, Default)]
pub(crate) struct Played {
    /// What waits to be read.
    pub(crate) queue: Vec<Queued>,
    /// What letting the devices go queues: the releases of what is held.
    pub(crate) released: Vec<Queued>,
    /// What taking them again queues: the devices found again.
    pub(crate) found: Vec<Queued>,
    /// Every call, in order: `read`, `suspend`, `resume`, `set <name>`
    /// for a device set as it was read, `leds <locks>` for the lights.
    pub(crate) calls: Vec<String>,
    /// The size of the output each read counted an absolute pointer's
    /// position on, in order.
    pub(crate) spans: Vec<(u32, u32)>,
    /// Lines to say.
    pub(crate) said: Vec<Said>,
    /// The devices found since the session last took them, by name.
    pub(crate) added: Vec<String>,
    /// The tablets and pads plugged, described, the session takes after
    /// its next read.
    pub(crate) plugged: Vec<Plugged>,
    /// Whether taking them again fails.
    pub(crate) refuses_resume: bool,
    /// Whether reading them fails.
    pub(crate) fails_read: bool,
}

/// The devices, shared with the test that reads back what they were
/// asked.
#[derive(Debug)]
pub(crate) struct FakeDevices {
    pub(crate) played: Rc<RefCell<Played>>,
    descriptor: UnixStream,
    /// The other end, which a test writes to to wake the loop.
    pub(crate) waker: UnixStream,
}

impl FakeDevices {
    /// Devices whose queue holds `queue`, as the seat taken left it.
    pub(crate) fn holding(queue: Vec<Queued>) -> Self {
        let (descriptor, waker) = UnixStream::pair().expect("a socket pair");
        Self {
            played: Rc::new(RefCell::new(Played {
                queue,
                ..Played::default()
            })),
            descriptor,
            waker,
        }
    }

    /// Devices with nothing in their queue.
    pub(crate) fn none() -> Self {
        Self::holding(Vec::new())
    }
}

impl Devices for FakeDevices {
    fn events(&mut self, width: u32, height: u32) -> Result<Vec<Event>, Error> {
        let mut played = self.played.borrow_mut();
        played.calls.push(String::from("read"));
        played.spans.push((width, height));
        if played.fails_read {
            return Err(Error::Read(io::Error::other("the devices are gone")));
        }
        let mut events = Vec::new();
        for queued in std::mem::take(&mut played.queue) {
            match queued {
                Queued::Found(name) => {
                    played.calls.push(format!("set {name}"));
                    played.added.push(name.to_owned());
                    played.said.push((
                        Priority::Info,
                        &INPUT_DEVICE_TAKEN,
                        format!("the input device {name} is found"),
                    ));
                }
                Queued::Event(event) => events.push(event),
            }
        }
        Ok(events)
    }

    fn suspend(&mut self) {
        let mut played = self.played.borrow_mut();
        played.calls.push(String::from("suspend"));
        let released = played.released.clone();
        played.queue.extend(released);
    }

    fn resume(&mut self) -> Result<(), Error> {
        let mut played = self.played.borrow_mut();
        played.calls.push(String::from("resume"));
        if played.refuses_resume {
            return Err(Error::Seat(String::from("again")));
        }
        let found = played.found.clone();
        played.queue.extend(found);
        Ok(())
    }

    fn set_leds(&mut self, leds: Leds) {
        let lit: Vec<&str> = [
            (leds.num, "num"),
            (leds.caps, "caps"),
            (leds.scroll, "scroll"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect();
        self.played
            .borrow_mut()
            .calls
            .push(format!("leds {}", lit.join(" ")).trim_end().to_owned());
    }

    fn descriptor(&self) -> io::Result<OwnedFd> {
        self.descriptor.as_fd().try_clone_to_owned()
    }

    /// Readable from the test's first write to its waker on: nothing here
    /// reads the descriptor, so every read of the clients after it reads
    /// the devices too.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
    )]
    fn brought(&self) -> bool {
        let mut woken = [PollFd::new(&self.descriptor, PollFlags::IN)];
        let at_once = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        poll(&mut woken, Some(&at_once)).expect("the descriptor polled") > 0
    }

    fn take_said(&mut self) -> Vec<Said> {
        std::mem::take(&mut self.played.borrow_mut().said)
    }

    fn take_taken(&mut self) -> Vec<String> {
        std::mem::take(&mut self.played.borrow_mut().added)
    }

    fn take_plugged(&mut self) -> Vec<Plugged> {
        std::mem::take(&mut self.played.borrow_mut().plugged)
    }
}
