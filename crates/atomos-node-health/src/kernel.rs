// SPDX-License-Identifier: Apache-2.0

//! What wakes the watch, and nothing else: the kernel's announcement that
//! a hardware monitor or a memory controller came, went or changed (a
//! netlink socket of `NETLINK_KOBJECT_UEVENT` in the kernel's own group,
//! which a process without privilege may join, and which the kernel sends
//! to every network namespace of the first user namespace, a unit's own
//! among them: `lib/kobject_uevent.c`); a driver's notification of an
//! alarm held open (`POLLPRI`, `sysfs_notify`); and a timer of the boot
//! clock, for what raises no event -- a temperature against its mark, the
//! alarm of a driver that never notifies, a memory controller's counts.
//!
//! An announcement of any other device is read and passed over without a
//! round; one lost to a burst that ran the socket's buffer over
//! (`ENOBUFS`) may have been a monitor's, and the monitors are listed
//! again.

use std::os::fd::{BorrowedFd, OwnedFd};
use std::time::{Duration, Instant};

use atomos_hardware::uevent::{Action, Announcement};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::netlink::{self, SocketAddrNetlink};
use atomos_syscall::net::{RecvFlags, Waiting as Blocking};
use atomos_syscall::time::{Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec};
use atomos_syscall_process::Errno;

/// The kernel's multicast group of its own announcements; the second is
/// udev's, which a unit in a network namespace of its own never hears.
const KERNEL_GROUP: u32 = 1;

/// The longest announcement read whole: the kernel's own bound
/// (`UEVENT_BUFFER_SIZE`, 2048) with room to spare.
const ANNOUNCEMENT: usize = 8192;

/// What an alarm held open is waited for with: the driver's notification,
/// and the file's failure (`Documentation/filesystems/sysfs.rst`).
pub const NOTIFIED: PollFlags = PollFlags::PRI.union(PollFlags::ERROR);

/// The subsystem whose announcements make a round due: the hardware
/// monitors'.
const MONITORS: &[u8] = b"hwmon";

/// Where EDAC's devices are, whose announcements make a round due too. By
/// place, not by subsystem: each memory controller and its modules are of
/// a bus of their own, `mc<N>` (`drivers/edac/edac_mc_sysfs.c`), and only
/// the directory above them is of the subsystem `edac`.
const CONTROLLERS: &[u8] = b"/devices/system/edac/";

atomos_error::error! {
    /// Why the watch cannot wait.
    #[derive(Debug)]
    pub enum Error {
        /// The kernel's announcements could not be listened to.
        #[error("the kernel's announcements of its devices cannot be listened to")]
        Listen(#[source] Errno),
        /// The boot clock's timer could not be made or set.
        #[error("a timer of the boot clock could not be made or set")]
        Timer(#[source] Errno),
        /// The wait failed.
        #[error("the kernel's announcements and the alarms could not be waited for")]
        Wait(#[source] Errno),
    }
}

/// What woke the watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Wake {
    /// A round is due: the period passed, an alarm was notified, or a
    /// monitor or a controller was announced.
    pub round: bool,
    /// The monitors are to be listed again: one came, went or moved, an
    /// alarm held open failed, or an announcement was lost.
    pub listing: bool,
}

/// How the watch waits.
pub trait Waiting {
    /// The period of the timer: `Some` arms it, from now on; `None`
    /// disarms it.
    ///
    /// # Errors
    ///
    /// [`Error::Timer`], where the timer cannot be set.
    fn pace(&mut self, period: Option<Duration>) -> Result<(), Error>;

    /// Waits until something in `alarms` is notified, the kernel announces
    /// a device, the period passes, or `longest` passes where it says a
    /// time; says what woke it, every announcement read.
    ///
    /// # Errors
    ///
    /// [`Error`], where the wait fails.
    fn wait(
        &mut self,
        alarms: &[(BorrowedFd<'_>, PollFlags)],
        longest: Option<Duration>,
    ) -> Result<Wake, Error>;

    /// The moment now, on the clock the waits are measured by.
    fn now(&self) -> Instant;
}

/// The kernel: its announcements, and a timer of its boot clock, which
/// counts the time a machine slept, so that a period that ran out while it
/// slept is a round as it wakes.
#[derive(Debug)]
pub struct Kernel {
    announcements: OwnedFd,
    timer: OwnedFd,
}

impl Kernel {
    /// Listening to the kernel's announcements, in the kernel's group.
    ///
    /// # Errors
    ///
    /// [`Error::Listen`] where the kernel refuses the socket, and
    /// [`Error::Timer`] where it makes no timer.
    pub fn open() -> Result<Self, Error> {
        let socket =
            netlink::socket(netlink::KOBJECT_UEVENT, Blocking::Returns).map_err(Error::Listen)?;
        atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, KERNEL_GROUP))
            .map_err(Error::Listen)?;
        Self::over(socket)
    }

    /// Announcements that come on `announcements`, a socket that does not
    /// wait.
    ///
    /// # Errors
    ///
    /// [`Error::Timer`], where the kernel makes no timer.
    pub fn over(announcements: OwnedFd) -> Result<Self, Error> {
        let timer =
            atomos_syscall::time::timerfd_create(TimerfdClockId::Boottime, TimerfdFlags::NONBLOCK)
                .map_err(Error::Timer)?;
        Ok(Self {
            announcements,
            timer,
        })
    }

    /// Every announcement waiting, read: what they make due.
    fn drained(&self) -> Result<Wake, Error> {
        let mut buffer = [0_u8; ANNOUNCEMENT];
        let mut wake = Wake::default();
        loop {
            let received =
                atomos_syscall::net::recv(&self.announcements, &mut buffer, RecvFlags::DONTWAIT);
            match heard(received.map(|(came, _)| &buffer[..came.min(ANNOUNCEMENT)]))? {
                Some(heard) => {
                    wake.round |= heard.round;
                    wake.listing |= heard.listing;
                }
                None => return Ok(wake),
            }
        }
    }
}

/// What one read of the announcements, `received`, makes due; none where
/// none waits any more.
///
/// # Errors
///
/// [`Error::Wait`] where the socket failed.
fn heard(received: Result<&[u8], Errno>) -> Result<Option<Wake>, Error> {
    match received {
        Ok(said) => Ok(Some(announced(said))),
        Err(Errno::NOBUFS) => Ok(Some(Wake {
            round: true,
            listing: true,
        })),
        Err(Errno::AGAIN) => Ok(None),
        Err(error) => Err(Error::Wait(error)),
    }
}

/// What an announcement makes due: a round where it is a monitor's or a
/// controller's, and a listing where one came, went or moved.
#[must_use]
pub fn announced(said: &[u8]) -> Wake {
    let Some(announcement) = Announcement::read(said) else {
        return Wake::default();
    };
    let ours =
        announcement.subsystem() == Some(MONITORS) || announcement.path().starts_with(CONTROLLERS);
    Wake {
        round: ours,
        listing: ours
            && matches!(
                announcement.action(),
                Action::Add | Action::Remove | Action::Move
            ),
    }
}

impl Waiting for Kernel {
    fn pace(&mut self, period: Option<Duration>) -> Result<(), Error> {
        // A period of nought disarms, as `None` does: timerfd_settime(2).
        let every = Timespec::from(period.unwrap_or(Duration::ZERO));
        atomos_syscall::time::timerfd_settime(
            &self.timer,
            TimerfdTimerFlags::empty(),
            &Itimerspec {
                it_interval: every,
                it_value: every,
            },
        )
        .map_err(Error::Timer)?;
        Ok(())
    }

    fn wait(
        &mut self,
        alarms: &[(BorrowedFd<'_>, PollFlags)],
        longest: Option<Duration>,
    ) -> Result<Wake, Error> {
        let mut asked: Vec<PollFd<'_>> = Vec::with_capacity(alarms.len() + 2);
        asked.push(PollFd::new(&self.announcements, PollFlags::IN));
        asked.push(PollFd::new(&self.timer, PollFlags::IN));
        asked.extend(
            alarms
                .iter()
                .map(|(descriptor, events)| PollFd::new(descriptor, *events)),
        );
        let timeout = longest.map(Timespec::from);
        atomos_syscall::io::retry_on_intr(|| {
            atomos_syscall::event::poll(&mut asked, timeout.as_ref())
        })
        .map_err(Error::Wait)?;
        let mut wake = Wake::default();
        if !asked[1].revents().is_empty() {
            // How often it expired is nothing to the watch: one round. The
            // read clears it; it fails only where the timer has not expired
            // (`EAGAIN`, timerfd_create(2)), which poll just said it had.
            let mut expired = [0_u8; 8];
            let _ = atomos_syscall::io::read(&self.timer, &mut expired);
            wake.round = true;
        }
        for alarm in &asked[2..] {
            let events = alarm.revents();
            if !events.is_empty() {
                wake.round = true;
                // A file whose monitor is gone, or that is no file any more.
                wake.listing |= events.intersects(PollFlags::HUP | PollFlags::NVAL);
            }
        }
        if !asked[0].revents().is_empty() {
            let announced = self.drained()?;
            wake.round |= announced.round;
            wake.listing |= announced.listing;
        }
        Ok(wake)
    }

    fn now(&self) -> Instant {
        Instant::now()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;

    use atomos_syscall::event::PollFlags;
    use atomos_syscall_process::Errno;

    use super::{Kernel, NOTIFIED, Waiting, Wake, announced, heard};

    /// A wake of `round` and `listing`.
    const fn wake(round: bool, listing: bool) -> Wake {
        Wake { round, listing }
    }

    /// Verifies: REQ-OBSERVE-5. Technique: decision-table. Oracle: specification.
    /// Every rule of what an announcement makes due: a monitor's or a
    /// controller's change a round, its coming, going or moving a listing
    /// too; any other device's, and what is no announcement, nothing.
    #[test]
    fn an_announcement_makes_a_round_due_where_it_is_a_monitor_s_or_a_controller_s() {
        assert_eq!(
            announced(b"change@/devices/platform/nct6775.656/hwmon/hwmon2\0SUBSYSTEM=hwmon\0NAME=fan1_alarm\0"),
            wake(true, false)
        );
        for action in ["add", "remove", "move"] {
            let said = format!("{action}@/devices/virtual/hwmon/hwmon9\0SUBSYSTEM=hwmon\0");
            assert_eq!(announced(said.as_bytes()), wake(true, true), "{action}");
        }
        assert_eq!(
            announced(b"add@/devices/system/edac/mc/mc0\0SUBSYSTEM=mc0\0"),
            wake(true, true)
        );
        assert_eq!(
            announced(b"remove@/devices/system/edac/mc/mc1/dimm3\0SUBSYSTEM=mc1\0"),
            wake(true, true)
        );
        assert_eq!(
            announced(b"change@/devices/system/edac/mc\0SUBSYSTEM=edac\0"),
            wake(true, false)
        );
        assert_eq!(
            announced(b"add@/devices/system/edacs\0SUBSYSTEM=edac\0"),
            wake(false, false)
        );
        assert_eq!(
            announced(b"bind@/devices/virtual/hwmon/hwmon9\0SUBSYSTEM=hwmon\0"),
            wake(true, false)
        );
        assert_eq!(
            announced(b"change@/devices/LNXSYSTM:00/BAT0\0SUBSYSTEM=power_supply\0"),
            wake(false, false)
        );
        assert_eq!(announced(b"add@/devices/x\0"), wake(false, false));
        assert_eq!(announced(b"libudev\0\xfe\xed"), wake(false, false));
    }

    /// Verifies: REQ-OBSERVE-5. Technique: partition. Oracle: specification.
    /// Equivalence partitioning of a read of the socket (netlink(7),
    /// recv(2)): an announcement, a buffer run over, nothing waiting, a
    /// failure.
    #[test]
    fn each_read_of_the_socket_says_what_it_makes_due() {
        assert_eq!(
            heard(Ok(b"add@/x\0SUBSYSTEM=hwmon\0")).ok(),
            Some(Some(wake(true, true)))
        );
        assert_eq!(heard(Err(Errno::NOBUFS)).ok(), Some(Some(wake(true, true))));
        assert_eq!(heard(Err(Errno::AGAIN)).ok(), Some(None));
        let failed = heard(Err(Errno::BADF)).expect_err("a failure");
        assert_eq!(
            failed.to_string(),
            "the kernel's announcements and the alarms could not be waited for"
        );
    }

    /// A kernel whose announcements come from the test: the other end of a
    /// datagram socket pair, which does not wait.
    fn told() -> (Kernel, UnixDatagram) {
        let (ours, theirs) = UnixDatagram::pair().expect("a pair");
        ours.set_nonblocking(true).expect("not waiting");
        (Kernel::over(OwnedFd::from(ours)).expect("a timer"), theirs)
    }

    /// Verifies: REQ-OBSERVE-5. Technique: scenario. Oracle: observation.
    /// The waits of the watch, each woken by its cause alone: an
    /// announcement of a monitor, of another device, a notified alarm (a
    /// pipe written stands for the driver's `sysfs_notify`), a closed one,
    /// the period passed, and nothing within the longest wait -- an alarm
    /// held that nobody notified among them.
    #[test]
    fn each_cause_wakes_the_watch_and_nothing_else_does() {
        let (mut kernel, theirs) = told();
        kernel.pace(None).expect("disarmed");
        theirs
            .send(b"change@/devices/virtual/hwmon/hwmon0\0SUBSYSTEM=hwmon\0")
            .expect("sent");
        theirs
            .send(b"add@/devices/usb1\0SUBSYSTEM=usb\0")
            .expect("sent");
        assert_eq!(kernel.wait(&[], None).expect("woken"), wake(true, false));
        theirs
            .send(b"add@/devices/usb1\0SUBSYSTEM=usb\0")
            .expect("sent");
        assert_eq!(kernel.wait(&[], None).expect("woken"), wake(false, false));
        // Nothing waiting: a look and no wait.
        assert_eq!(
            kernel.wait(&[], Some(Duration::ZERO)).expect("looked"),
            wake(false, false)
        );
        // An alarm held that no driver notified: a look, and no wake.
        let (quiet, _writer) = std::io::pipe().expect("a pipe");
        assert_eq!(
            kernel
                .wait(&[(quiet.as_fd(), NOTIFIED)], Some(Duration::ZERO))
                .expect("looked"),
            wake(false, false)
        );
        let (reading, mut writing) = std::io::pipe().expect("a pipe");
        writing.write_all(b"1").expect("notified");
        assert_eq!(
            kernel
                .wait(&[(reading.as_fd(), PollFlags::IN)], None)
                .expect("woken"),
            wake(true, false)
        );
        // A pipe whose writer is gone hangs up, as a file of a monitor
        // removed fails.
        drop(writing);
        assert_eq!(
            kernel
                .wait(&[(reading.as_fd(), NOTIFIED)], None)
                .expect("woken"),
            wake(true, true)
        );
        kernel.pace(Some(Duration::from_millis(1))).expect("armed");
        assert_eq!(kernel.wait(&[], None).expect("woken"), wake(true, false));
        kernel.pace(None).expect("disarmed");
        assert_eq!(
            kernel.wait(&[], Some(Duration::ZERO)).expect("looked"),
            wake(false, false)
        );
    }

    /// Verifies: REQ-OBSERVE-5. Technique: partition. Oracle: observation.
    /// The kernel's own announcements are joined without privilege.
    #[test]
    fn the_kernel_s_announcements_are_listened_to_without_privilege() {
        let mut kernel = Kernel::open().expect("listening");
        assert!(kernel.wait(&[], Some(Duration::ZERO)).is_ok());
        // Its clock, the waits' and the watch's: the monotonic one.
        let before = std::time::Instant::now();
        assert!(kernel.now() >= before);
    }
}
