// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Hot plug as udev says it: a DRM card's event on udev's group of
//! `NETLINK_KOBJECT_UEVENT`, heard as Mutter hears it through `GUdev`.
//!
//! The socket, its filter and the reading of libudev's message are
//! atomos-syscall's ([`atomos_syscall::net::netlink::udev`], the one reader
//! of udev's events in atomos): the socket hears `drm`'s events alone, so
//! that no other wakes the compositor (desktop-quality SP-11), and an event
//! is taken only from root, as libudev takes it. What is the compositor's
//! is what an event means to it: a hot plug of its card is a `change` of
//! it with `HOTPLUG=1`, and taken as a hint and nothing more: the
//! compositor reads the connectors from the device again, and only what
//! the device says counts.

use std::collections::BTreeSet;
use std::os::fd::{AsFd, OwnedFd};

use atomos_journal::message::compositor::COMPOSITOR_UEVENT_UNREAD;
use atomos_journal::{Priority, Said};
use atomos_syscall::net::netlink::udev::{self, Event, Heard, Refusal};
use atomos_syscall::net::netlink::uevent::Action;
use atomos_syscall_process::Errno;

/// The subsystem of a DRM card's events.
pub const DRM: &str = "drm";

/// A socket of udev's group that hears only DRM cards' events, and does
/// not wait: no privilege is needed to listen.
///
/// # Errors
///
/// What the kernel answered.
pub fn open() -> Result<OwnedFd, Errno> {
    udev::open(DRM)
}

/// Whether `event` says a connector of the DRM card of device number
/// `major`:`minor` may have changed: a `change` of the card with
/// `HOTPLUG=1`.
#[must_use]
pub fn is_hot_plug_of(event: &Event<'_>, major: u32, minor: u32) -> bool {
    let number = |key| {
        event
            .field(key)
            .and_then(|value| std::str::from_utf8(value).ok())
            .and_then(|value| value.parse::<u32>().ok())
    };
    event.action() == Action::Change
        && event.subsystem() == DRM.as_bytes()
        && event.field("HOTPLUG") == Some(b"1")
        && number("MAJOR") == Some(major)
        && number("MINOR") == Some(minor)
}

/// Whether what a read `heard` says a connector of the card `major`:`minor`
/// may have changed: a hot plug of it from root; events lost in a storm
/// (`ENOBUFS`), one of which may have been the card's; or a message of
/// root's that could not be read, which may have been too.
#[must_use]
pub fn says_hot_plug(heard: &Heard<'_>, major: u32, minor: u32) -> bool {
    match heard {
        Heard::Event(event) => is_hot_plug_of(event, major, minor),
        Heard::Lost | Heard::Refused(_) => true,
        Heard::Foreign(_) | Heard::Ended => false,
    }
}

/// The refusals of root's messages the compositor has warned of: each
/// once, for udev's form departing from what the reader takes is to be
/// said (the owner's rules: diagnostics everywhere, a departure detected
/// and said).
#[derive(Debug, Default)]
pub struct Refusals(BTreeSet<Refusal>);

impl Refusals {
    /// Whether `heard` says a connector of the card `major`:`minor` may have
    /// changed ([`says_hot_plug`]); a refusal not warned of before told to
    /// `said`, at `warning`.
    pub fn heard(
        &mut self,
        heard: &Heard<'_>,
        (major, minor): (u32, u32),
        said: &mut Vec<Said>,
    ) -> bool {
        if let Heard::Refused(refusal) = heard
            && self.0.insert(*refusal)
        {
            said.push((
                Priority::Warning,
                &COMPOSITOR_UEVENT_UNREAD,
                format!(
                    "a message of udev's of the card cannot be read, so its monitors are read \
                     again: {}",
                    atomos_error::said(refusal)
                ),
            ));
        }
        says_hot_plug(heard, major, minor)
    }
}

/// Whether the events `socket` has queued say a connector of the card
/// `major`:`minor` may have changed, each refusal among them told to
/// `said` once by `refusals`; all of them are read, until none is left or
/// the socket cannot be read.
pub fn hot_plugged(
    socket: impl AsFd,
    card: (u32, u32),
    refusals: &mut Refusals,
    said: &mut Vec<Said>,
) -> bool {
    let mut plugged = false;
    // A socket that cannot be read ends the reading, and what was read is
    // the answer: the device is read again when the session comes back.
    let _ = udev::for_each_queued(socket, |heard| {
        plugged |= refusals.heard(heard, card, said);
    });
    plugged
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_event_loop::{EventLoop, Generic, PostAction};
    use atomos_journal::Priority;
    use atomos_journal::message::compositor::COMPOSITOR_UEVENT_UNREAD;
    use atomos_syscall::net::netlink::udev::{self, Event, Heard, Refusal};
    use atomos_syscall::net::{self, AddressFamily, SocketAddrUnix, SocketType};
    use atomos_syscall::process;
    use atomos_testkit::timeout::Timeout;
    use atomos_testkit::udev::event;

    use super::{DRM, Refusals, hot_plugged, is_hot_plug_of, open, says_hot_plug};

    /// The fields of a hot plug of card 0 as udev sends it.
    const HOT_PLUG: [&[u8]; 10] = [
        b"ACTION=change",
        b"DEVPATH=/devices/pci0000:00/0000:00:02.0/drm/card0",
        b"SUBSYSTEM=drm",
        b"HOTPLUG=1",
        b"CONNECTOR=95",
        b"DEVNAME=/dev/dri/card0",
        b"DEVTYPE=drm_minor",
        b"SEQNUM=4242",
        b"MAJOR=226",
        b"MINOR=0",
    ];

    /// A hot plug of card 0 as udev sends it.
    fn hot_plug() -> Vec<u8> {
        event(DRM, &HOT_PLUG)
    }

    /// A battery's change of charge as udev sends it.
    fn battery() -> Vec<u8> {
        event(
            "power_supply",
            &[
                b"ACTION=change",
                b"DEVPATH=/devices/LNXSYSTM:00/LNXSYBUS:00/PNP0C0A:00/power_supply/BAT0",
                b"SUBSYSTEM=power_supply",
                b"POWER_SUPPLY_CAPACITY=87",
                b"SEQNUM=4243",
            ],
        )
    }

    #[test]
    fn a_card_s_hot_plug_is_heard_for_that_card_alone() {
        let bytes = hot_plug();
        let event = Event::read(&bytes).expect("an event");
        assert!(is_hot_plug_of(&event, 226, 0));
        assert!(!is_hot_plug_of(&event, 226, 1));
        assert!(!is_hot_plug_of(&event, 227, 0));
        let heard = Heard::Event(event);
        assert!(says_hot_plug(&heard, 226, 0));
        assert!(!says_hot_plug(&heard, 226, 1));
        // Not from root, or from no one said: not heard.
        assert!(!says_hot_plug(&Heard::Foreign(Some(1000)), 226, 0));
        assert!(!says_hot_plug(&Heard::Foreign(None), 226, 0));
        // A stream's end, which a netlink socket never has, says nothing.
        assert!(!says_hot_plug(&Heard::Ended, 226, 0));
        // A message of root's that cannot be read may have been the card's.
        assert!(says_hot_plug(&Heard::Refused(Refusal::Prefix), 226, 0));
        // An event lost to an overflow may have been the card's.
        assert!(says_hot_plug(&Heard::Lost, 226, 0));
    }

    #[test]
    fn each_refusal_of_a_message_of_root_s_is_warned_of_once() {
        let mut refusals = Refusals::default();
        let mut said = Vec::new();
        let repeated = Heard::Refused(Refusal::Repeated { index: 4 });
        assert!(refusals.heard(&repeated, (226, 0), &mut said));
        assert!(refusals.heard(&repeated, (226, 0), &mut said));
        assert!(refusals.heard(&Heard::Refused(Refusal::Magic), (226, 0), &mut said));
        assert!(!refusals.heard(&Heard::Foreign(None), (226, 0), &mut said));
        assert_eq!(
            said,
            [
                (
                    Priority::Warning,
                    &COMPOSITOR_UEVENT_UNREAD,
                    "a message of udev's of the card cannot be read, so its monitors are read \
                     again: field 4 of an event gives a key again"
                        .to_owned()
                ),
                (
                    Priority::Warning,
                    &COMPOSITOR_UEVENT_UNREAD,
                    "a message of udev's of the card cannot be read, so its monitors are read \
                     again: an event of libudev's name carries another magic"
                        .to_owned()
                ),
            ]
        );
    }

    #[test]
    fn other_events_of_the_card_are_no_hot_plug() {
        for (from, to) in [
            (&b"HOTPLUG=1"[..], &b"HOTPLUG=0"[..]),
            (b"SUBSYSTEM=drm", b"SUBSYSTEM=input"),
            (b"ACTION=change", b"ACTION=add"),
            (b"MINOR=0", b"MINOR=zero"),
            (b"MINOR=0", b"MINOR=\xff"),
            (b"MAJOR=226", b"NOMAJOR=226"),
        ] {
            let fields = HOT_PLUG.map(|field| if field == from { to } else { field });
            let bytes = event(DRM, &fields);
            let event = Event::read(&bytes).expect("an event");
            assert!(!is_hot_plug_of(&event, 226, 0), "{to:?}");
        }
        let bytes = battery();
        let event = Event::read(&bytes).expect("an event");
        assert!(!is_hot_plug_of(&event, 226, 0));
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "its tests play udev's monitor, a kernel uevent sent to the compositor's filtered socket (ci/raw-datagram-senders.tsv)"
    )]
    fn a_battery_s_events_never_wake_the_compositor_and_a_card_s_wake_it_once() {
        let directory = atomos_testkit::shallow::directory("compositor-udev").expect("a directory");
        let path = SocketAddrUnix::new(directory.path().join("udev")).expect("short");
        let reader = net::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("a socket");
        net::bind(&reader, &path).expect("bound");
        // Given the filter of udev's group for `DRM`, as the compositor's
        // socket is.
        udev::restrict(&reader, DRM).expect("restricted");
        let writer = net::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("a socket");
        let mut events = EventLoop::<Rc<Cell<usize>>>::new().expect("a loop");
        let woken = Rc::new(Cell::new(0));
        let socket = reader.try_clone().expect("the socket again");
        events
            .handle()
            .insert_source(
                Generic::<_, std::convert::Infallible>::new(reader),
                move |_, woken: &mut Rc<Cell<usize>>| {
                    woken.set(woken.get() + 1);
                    // Ours is no root: heard, and not believed.
                    let said =
                        hot_plugged(&socket, (226, 0), &mut Refusals::default(), &mut Vec::new());
                    assert_eq!(said, process::getuid().as_raw() == 0);
                    Ok(PostAction::Continue)
                },
            )
            .expect("watched");
        let mut state = Rc::clone(&woken);
        for _ in 0..100 {
            net::sendto(&writer, &battery(), &path).expect("sent");
            // The kernel's own form, and another magic, are dropped too.
            net::sendto(&writer, b"change@/devices/x\0SUBSYSTEM=drm\0", &path).expect("sent");
        }
        // A datagram is queued, or dropped by the filter, before its send
        // returns: what would wake the loop is there to be seen at once.
        events
            .dispatch(Some(Duration::ZERO), &mut state)
            .expect("turned");
        assert_eq!(woken.get(), 0, "a battery's event woke the compositor");
        net::sendto(&writer, &hot_plug(), &path).expect("sent");
        events
            .dispatch(Some(Timeout::Answer.duration()), &mut state)
            .expect("turned");
        assert_eq!(woken.get(), 1);
        events
            .dispatch(Some(Duration::ZERO), &mut state)
            .expect("turned");
        assert_eq!(woken.get(), 1, "read whole at the one wake");
    }

    #[test]
    fn udev_s_group_is_listened_to_without_a_privilege() {
        let socket = open().expect("udev's group");
        // Nothing has come: nothing is said.
        assert!(!hot_plugged(
            &socket,
            (226, 0),
            &mut Refusals::default(),
            &mut Vec::new()
        ));
        // A descriptor that is no socket ends the reading, nothing said.
        let file = tempfile::tempfile().expect("a file");
        assert!(!hot_plugged(
            &file,
            (226, 0),
            &mut Refusals::default(),
            &mut Vec::new()
        ));
    }
}
