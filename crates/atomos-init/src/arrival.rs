// SPDX-License-Identifier: Apache-2.0

//! The disk the machine starts from, waited for as the kernel announces its
//! devices -- never by looking again on a timer (B4-12).
//!
//! PID 1 opens a socket in the kernel's group of `NETLINK_KOBJECT_UEVENT`
//! before it loads a driver for storage, so that every device that appears
//! from then on is announced to it, and then looks once: at the buses' devices in
//! sysfs, loading each driver for storage, and at the disks there. What
//! was there before the socket was opened is in sysfs, and what comes
//! after is announced: nothing falls between. It looks again only when an
//! announcement could change what it finds -- a disk or a partition added
//! or changed, or a device added whose driver may show more storage -- and
//! never after the deadline. A look reads sysfs whole, so that an
//! announcement is a reason to look and never the thing looked at: one
//! that was lost to a full buffer, or could not be read, is a reason too.
//!
//! What is decided is here and pure; the socket, and the looking, are the
//! program's. The kernel keeps on the socket only what may call for a look
//! ([`HEARD`]): a device added, and a block device changed.

use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use atomos_boot_disk::esp;
use atomos_syscall::net::netlink::uevent::{Action, Announcement, Heard, Matcher};

/// The announcements the kernel keeps on PID 1's socket: every device
/// added -- whether its modalias is of storage is judged here, as no
/// socket's filter can -- and a block device changed.
pub const HEARD: Matcher<'static> = Matcher::Any(&[
    Matcher::Action(&[Action::Add]),
    Matcher::All(&[
        Matcher::Subsystem(&[b"block"]),
        Matcher::Action(&[Action::Change]),
    ]),
]);

/// A block device -- a disk or a partition -- added or changed.
const STORAGE_CHANGED: Matcher<'static> = Matcher::All(&[
    Matcher::Subsystem(&[b"block"]),
    Matcher::Action(&[Action::Add, Action::Change]),
]);

/// A USB device added -- the device, not one of its interfaces.
const USB_DEVICE_ADDED: Matcher<'static> = Matcher::All(&[
    Matcher::Subsystem(&[b"usb"]),
    Matcher::Action(&[Action::Add]),
    Matcher::Field("DEVTYPE", b"usb_device"),
]);

/// The kernel's announcements, as a wait for a disk hears them.
pub trait Announcements {
    /// Why they could not be heard.
    type Error;

    /// Waits until the kernel announces what [`calls_for_a_look`], or
    /// `deadline` passes: when that was heard, or nothing at the deadline.
    ///
    /// # Errors
    ///
    /// [`Self::Error`], where the announcements cannot be heard.
    fn heard(&mut self, deadline: Instant) -> Result<Option<Instant>, Self::Error>;
}

/// What a wait for a disk came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Waited<T, P> {
    /// Found at the first look, before any announcement was waited for.
    Present(T),
    /// Found at a look an announcement called for.
    Announced {
        /// What was found.
        found: T,
        /// The looks it took, the first among them.
        looks: u32,
        /// How long after the announcement it was found: the look's own
        /// time.
        after: Duration,
    },
    /// Not found by the deadline: what the last look left.
    Expired(P),
}

/// What `look` finds, looked for once and then again at each announcement
/// [`Announcements::heard`] gives until `deadline`: `look` breaks with
/// what it found, or continues with what it leaves where nothing is.
///
/// # Errors
///
/// What `look` fails with, and the announcements' failure.
pub fn awaited<A, T, P, E>(
    announcements: &mut A,
    deadline: Instant,
    mut look: impl FnMut() -> Result<ControlFlow<T, P>, E>,
) -> Result<Waited<T, P>, E>
where
    A: Announcements,
    E: From<A::Error>,
{
    let mut left = match look()? {
        ControlFlow::Break(found) => return Ok(Waited::Present(found)),
        ControlFlow::Continue(left) => left,
    };
    let mut looks = 1;
    while let Some(heard) = announcements.heard(deadline)? {
        looks += 1;
        match look()? {
            ControlFlow::Break(found) => {
                return Ok(Waited::Announced {
                    found,
                    looks,
                    after: heard.elapsed(),
                });
            }
            ControlFlow::Continue(still) => left = still,
        }
    }
    Ok(Waited::Expired(left))
}

/// Whether what one read of the kernel's announcements heard calls for a
/// look: a block device -- a disk or a partition -- added or changed; a
/// device added whose modalias is of storage or what hangs it off
/// ([`esp::holds_storage`]), whose driver a look loads; a USB device added,
/// which carries no modalias, and whose interfaces -- a stick's
/// mass-storage one among them -- the kernel shows only once the device is
/// authorised, so that where devices are admitted one at a time it is a
/// look that lets them show; and what was lost or could not be read, as it
/// may have been any of these. Not a stream's end, which is no device's.
#[must_use]
pub fn calls_for_a_look(heard: &Heard<'_>) -> bool {
    match heard {
        Heard::Announced(announcement) => of_storage(announcement),
        Heard::Refused(_) | Heard::Lost => true,
        Heard::Ended => false,
    }
}

/// Whether `announcement` is of a block device added or changed, of a USB
/// device added, or of a device of storage added.
fn of_storage(announcement: &Announcement<'_>) -> bool {
    STORAGE_CHANGED.matches(announcement)
        || USB_DEVICE_ADDED.matches(announcement)
        || (announcement.action() == Action::Add
            && announcement
                .field("MODALIAS")
                .and_then(|modalias| std::str::from_utf8(modalias).ok())
                .is_some_and(esp::holds_storage))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::ops::ControlFlow;
    use std::time::Instant;

    use atomos_syscall::net::netlink::uevent::{Action, Announcement, Heard, Refusal};
    use atomos_testkit::uevent::announcement;

    use super::{Announcements, HEARD, Waited, awaited, calls_for_a_look};

    /// Announcements a test plays: each a time heard, or the deadline.
    struct Played {
        heard: VecDeque<Option<Instant>>,
        asked: u32,
    }

    impl Announcements for Played {
        type Error = &'static str;

        fn heard(&mut self, _: Instant) -> Result<Option<Instant>, &'static str> {
            self.asked += 1;
            self.heard.pop_front().ok_or("asked past the deadline")
        }
    }

    fn played(heard: &[Option<Instant>]) -> Played {
        Played {
            heard: heard.iter().copied().collect(),
            asked: 0,
        }
    }

    /// A look that finds the disk at its `at`th time, from one, and leaves
    /// its count before.
    fn finding_at(at: u32) -> impl FnMut() -> Result<ControlFlow<&'static str, u32>, &'static str> {
        let mut looked = 0;
        move || {
            looked += 1;
            Ok(if looked == at {
                ControlFlow::Break("vdb")
            } else {
                ControlFlow::Continue(looked)
            })
        }
    }

    #[test]
    fn a_disk_there_before_the_socket_is_found_at_the_first_look_without_a_wait() {
        let mut announcements = played(&[]);
        let waited = awaited(&mut announcements, Instant::now(), finding_at(1));
        assert_eq!(waited, Ok(Waited::Present("vdb")));
        assert_eq!(announcements.asked, 0);
    }

    #[test]
    fn a_disk_announced_later_is_found_at_the_look_its_announcement_calls_for() {
        let now = Instant::now();
        let mut announcements = played(&[Some(now), Some(now), None]);
        let waited = awaited(&mut announcements, now, finding_at(3));
        assert!(
            matches!(
                waited,
                Ok(Waited::Announced {
                    found: "vdb",
                    looks: 3,
                    after,
                }) if after <= now.elapsed()
            ),
            "{waited:?}"
        );
        // No look after the one that found it, and no wait.
        assert_eq!(announcements.asked, 2);
    }

    #[test]
    fn a_disk_never_announced_leaves_the_last_look_at_the_deadline() {
        let now = Instant::now();
        let mut announcements = played(&[Some(now), None]);
        let waited = awaited(&mut announcements, now, finding_at(9));
        assert_eq!(waited, Ok(Waited::Expired(2)));
        assert_eq!(announcements.asked, 2);
    }

    #[test]
    fn a_look_s_failure_and_the_announcements_end_the_wait_with_theirs() {
        let mut announcements = played(&[]);
        let failing = || Err::<ControlFlow<(), ()>, _>("unloaded");
        assert_eq!(
            awaited(&mut announcements, Instant::now(), failing),
            Err("unloaded")
        );
        // Asked past what was played: the announcements' own failure.
        let mut announcements = played(&[]);
        assert_eq!(
            awaited(&mut announcements, Instant::now(), finding_at(2)),
            Err("asked past the deadline")
        );
    }

    /// Whether the announcement calls for a look; one that does is one the
    /// kernel keeps on PID 1's socket.
    fn calls(action: Action, devpath: &str, subsystem: &str, between: &str) -> bool {
        let fields: Vec<&str> = between.split_terminator('\0').collect();
        let message = announcement(action.word(), devpath, subsystem, &fields);
        let read = Announcement::read(&message).expect("an announcement in the kernel's form");
        let heard = HEARD.matches(&read);
        let looks = calls_for_a_look(&Heard::Announced(read));
        assert!(heard || !looks, "a look called for by what is not heard");
        looks
    }

    #[test]
    fn a_look_is_called_for_by_storage_added_or_changed_and_by_nothing_else() {
        let disk = "/devices/pci0000:00/0000:00:03.0/virtio1/block/vdb";
        let partition = "/devices/pci0000:00/0000:00:03.0/virtio1/block/vdb/vdb1";
        assert!(calls(Action::Add, disk, "block", "DEVTYPE=disk\0"));
        assert!(calls(
            Action::Add,
            partition,
            "block",
            "DEVTYPE=partition\0"
        ));
        // A medium put in, or a partition table read again.
        assert!(calls(
            Action::Change,
            disk,
            "block",
            "DISK_MEDIA_CHANGE=1\0"
        ));
        assert!(!calls(Action::Remove, disk, "block", ""));
        assert!(!calls(Action::Bind, disk, "block", ""));
        // The devices on the way to a USB stick's disk: its controller, its
        // mass-storage interface, its SCSI disk -- each the driver a look
        // loads; a hub's interface and a keyboard's are none.
        let xhci = "MODALIAS=pci:v00001B36d0000000Dsv00001AF4sd00001100bc0Csc03i30\0";
        assert!(calls(
            Action::Add,
            "/devices/pci0000:00/0000:00:04.0",
            "pci",
            xhci
        ));
        let stick = "MODALIAS=usb:v46F4p0001d0000dc00dsc00dp00ic08isc06ip50in00\0";
        assert!(calls(
            Action::Add,
            "/devices/usb2/2-1/2-1:1.0",
            "usb",
            stick
        ));
        let scsi = "MODALIAS=scsi:t-0x00\0";
        assert!(calls(
            Action::Add,
            "/devices/host0/target0:0:0/0:0:0:0",
            "scsi",
            scsi
        ));
        // The stick itself, before its interfaces: no modalias, and its
        // interfaces show only once it is authorised; a hub's or a
        // keyboard's device alike, as which it is shows on its interfaces.
        let device = "DEVTYPE=usb_device\0PRODUCT=46f4/1/0\0TYPE=0/0/0\0";
        assert!(calls(Action::Add, "/devices/usb2/2-1", "usb", device));
        assert!(!calls(Action::Remove, "/devices/usb2/2-1", "usb", device));
        assert!(!calls(Action::Change, "/devices/usb2/2-1", "usb", device));
        // A USB interface is a "usb_interface"; without a storage modalias
        // it calls for nothing.
        let interface = "DEVTYPE=usb_interface\0";
        assert!(!calls(
            Action::Add,
            "/devices/usb2/2-1/2-1:1.0",
            "usb",
            interface
        ));
        let hub = "MODALIAS=usb:v1D6Bp0003d0612dc09dsc00dp03ic09isc00ip00in00\0";
        assert!(!calls(Action::Add, "/devices/usb2/2-0:1.0", "usb", hub));
        let keyboard = "MODALIAS=usb:v0627p0001d0000dc00dsc00dp00ic03isc01ip01in00\0";
        assert!(!calls(
            Action::Add,
            "/devices/usb2/2-2/2-2:1.0",
            "usb",
            keyboard
        ));
        // Bound, changed or gone, a device of storage shows nothing new.
        assert!(!calls(
            Action::Bind,
            "/devices/usb2/2-1/2-1:1.0",
            "usb",
            stick
        ));
        assert!(!calls(
            Action::Remove,
            "/devices/usb2/2-1/2-1:1.0",
            "usb",
            stick
        ));
        assert!(!calls(
            Action::Add,
            "/devices/virtual/net/lo",
            "net",
            "INTERFACE=lo\0"
        ));
    }

    #[test]
    fn what_was_lost_or_unread_calls_for_a_look_and_an_end_does_not() {
        assert!(calls_for_a_look(&Heard::Lost));
        assert!(calls_for_a_look(&Heard::Refused(Refusal::Unterminated)));
        assert!(!calls_for_a_look(&Heard::Ended));
    }

    #[test]
    fn a_modalias_that_is_no_text_is_no_storage_s() {
        let mut message = announcement("add", "/devices/x", "usb", &["MODALIAS=usb:ic08"]);
        let at = message
            .windows(4)
            .position(|window| window == b"usb:")
            .expect("the modalias");
        message[at] = 0xff;
        let read = Announcement::read(&message).expect("an announcement in the kernel's form");
        assert!(!calls_for_a_look(&Heard::Announced(read)));
    }
}
