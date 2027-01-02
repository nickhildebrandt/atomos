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
//! What it hears of the kernel's announcements is said once, as two
//! matchers of the one listener (`atomos_syscall::net::netlink::uevent`):
//! [`WATCHED`], a monitor's or a controller's, makes a round due, and
//! [`LISTED`], one of them that came, went or moved, a listing too. The
//! kernel keeps on the watch's socket only what [`WATCHED`] may match --
//! another device's announcement, a battery's charge among them, never
//! wakes it. An announcement lost to a burst that ran the socket's buffer
//! over (`ENOBUFS`), or one that could not be read, may have been a
//! monitor's: it makes a round and a listing due. Once announcements made
//! a round due, the socket is left unread for [`SPACING`], so that however
//! many come -- a flood of what cannot be read among them -- they make at
//! most one round a second.

use std::os::fd::{BorrowedFd, OwnedFd};
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::Waiting as Blocking;
use atomos_syscall::net::netlink::uevent::{self, Action, Matcher, Spacing, Unheard};
use atomos_syscall::time::{Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec};
use atomos_syscall_process::Errno;

/// What an alarm held open is waited for with: the driver's notification,
/// and the file's failure (`Documentation/filesystems/sysfs.rst`).
pub const NOTIFIED: PollFlags = PollFlags::PRI.union(PollFlags::ERROR);

/// The announcements that make a round due: a hardware monitor's, of the
/// subsystem `hwmon`, and a memory controller's, by place, not by
/// subsystem -- each memory controller and its modules are of a bus of
/// their own, `mc<N>` (`drivers/edac/edac_mc_sysfs.c`), and only the
/// directory above them, where EDAC's devices are, is of the subsystem
/// `edac`.
pub const WATCHED: Matcher<'static> = Matcher::Any(&[
    Matcher::Subsystem(&[b"hwmon"]),
    Matcher::Under(b"/devices/system/edac/"),
]);

/// The announcements that make a listing of the monitors due too: one of
/// [`WATCHED`] that came, went or moved.
pub const LISTED: Matcher<'static> = Matcher::All(&[
    WATCHED,
    Matcher::Action(&[Action::Add, Action::Remove, Action::Move]),
]);

/// The least time between two rounds the announcements make due: a
/// monitor's burst -- a driver bound, its sensors added -- is one round, and
/// a sender that floods the group makes at most one round a second
/// ([`Spacing`]). A notified alarm and the period are not held by it.
pub const SPACING: Duration = Duration::from_secs(1);

/// Why the watch cannot wait.
#[derive(Debug, thiserror::Error)]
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
    /// The socket of the announcements ended, which a netlink socket never
    /// does.
    #[error("the kernel's announcements ended")]
    Ended,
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
/// slept is a round as it wakes. One buffer, of the longest announcement,
/// is kept for every read.
#[derive(Debug)]
pub struct Kernel {
    announcements: OwnedFd,
    buffer: Vec<u8>,
    receive: uevent::Receive,
    timer: OwnedFd,
    spacing: Spacing,
}

impl Kernel {
    /// Listening to the kernel's announcements of what [`WATCHED`] may
    /// match, in the kernel's group.
    ///
    /// # Errors
    ///
    /// [`Error::Listen`] where the kernel refuses the socket, and
    /// [`Error::Timer`] where it makes no timer.
    pub fn open() -> Result<Self, Error> {
        let socket = uevent::listen(Blocking::Returns, &WATCHED).map_err(Error::Listen)?;
        Self::over(socket, uevent::received)
    }

    /// Announcements that come on `announcements`, a socket that does not
    /// wait, each read by `receive`: the kernel's socket by
    /// `uevent::received`, a test's play of the kernel's datagrams by its
    /// own.
    ///
    /// # Errors
    ///
    /// [`Error::Timer`], where the kernel makes no timer.
    pub fn over(announcements: OwnedFd, receive: uevent::Receive) -> Result<Self, Error> {
        let timer =
            atomos_syscall::time::timerfd_create(TimerfdClockId::Boottime, TimerfdFlags::NONBLOCK)
                .map_err(Error::Timer)?;
        Ok(Self {
            announcements,
            buffer: vec![0; uevent::LONGEST],
            receive,
            timer,
            spacing: Spacing::new(SPACING),
        })
    }

    /// Every announcement waiting, read: what they make due.
    fn drained(&mut self) -> Result<Wake, Error> {
        let [round, listing] = uevent::drain(
            self.receive,
            &self.announcements,
            &mut self.buffer,
            [&WATCHED, &LISTED],
        )
        .map_err(|unheard| match unheard {
            Unheard::Ended => Error::Ended,
            Unheard::Failed(errno) => Error::Wait(errno),
        })?;
        Ok(Wake { round, listing })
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

    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted until 04-servingusers4b takes it onto the event loop, by 2027-03-26 (ci/owners.tsv, decision 0149)"
    )]
    fn wait(
        &mut self,
        alarms: &[(BorrowedFd<'_>, PollFlags)],
        longest: Option<Duration>,
    ) -> Result<Wake, Error> {
        let deadline = longest.and_then(|longest| Instant::now().checked_add(longest));
        loop {
            let now = Instant::now();
            // The announcements are left unread while the spacing holds
            // them ([`SPACING`]); the wait ends no later than its end.
            let held = self.spacing.held(now);
            let left = deadline.map(|deadline| deadline.saturating_duration_since(now));
            let mut asked: Vec<PollFd<'_>> = Vec::with_capacity(alarms.len() + 2);
            asked.push(PollFd::new(&self.timer, PollFlags::IN));
            asked.extend(
                alarms
                    .iter()
                    .map(|(descriptor, events)| PollFd::new(descriptor, *events)),
            );
            if held.is_none() {
                asked.push(PollFd::new(&self.announcements, PollFlags::IN));
            }
            let timeout = [left, held].into_iter().flatten().min().map(Timespec::from);
            let ready = atomos_syscall::io::retry_on_intr(|| {
                atomos_syscall::event::poll(&mut asked, timeout.as_ref())
            })
            .map_err(Error::Wait)?;
            if ready == 0 && held.is_some_and(|held| left.is_none_or(|left| held < left)) {
                // The spacing ended before the wait did: the announcements
                // are heard again.
                continue;
            }
            let announced = held.is_none()
                && asked
                    .last()
                    .is_some_and(|announcements| !announcements.revents().is_empty());
            let mut wake = Wake::default();
            if !asked[0].revents().is_empty() {
                // How often it expired is nothing to the watch: one round.
                // The read clears it; it fails only where the timer has not
                // expired (`EAGAIN`, timerfd_create(2)), which poll just said
                // it had.
                let mut expired = [0_u8; 8];
                let _ = atomos_syscall::io::read(&self.timer, &mut expired);
                wake.round = true;
            }
            for alarm in asked.iter().skip(1).take(alarms.len()) {
                let events = alarm.revents();
                if !events.is_empty() {
                    wake.round = true;
                    // A file whose monitor is gone, or that is no file any
                    // more.
                    wake.listing |= events.intersects(PollFlags::HUP | PollFlags::NVAL);
                }
            }
            drop(asked);
            if announced {
                let heard = self.drained()?;
                if heard.round {
                    self.spacing.kept(Instant::now());
                }
                wake.round |= heard.round;
                wake.listing |= heard.listing;
            }
            return Ok(wake);
        }
    }

    fn now(&self) -> Instant {
        Instant::now()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::os::unix::net::{UnixDatagram, UnixStream};
    use std::time::{Duration, Instant};

    use atomos_syscall::event::PollFlags;
    use atomos_syscall::net::netlink::uevent;
    use atomos_testkit::timeout::Timeout;
    use atomos_testkit::uevent::{announcement, played};

    use super::{Error, Kernel, NOTIFIED, SPACING, WATCHED, Waiting, Wake};

    /// A wake of `round` and `listing`.
    const fn wake(round: bool, listing: bool) -> Wake {
        Wake { round, listing }
    }

    /// A kernel whose announcements come from the test: the other end of a
    /// datagram socket pair, which does not wait.
    fn told() -> (Kernel, UnixDatagram) {
        let (ours, theirs) = UnixDatagram::pair().expect("a pair");
        ours.set_nonblocking(true).expect("not waiting");
        (
            Kernel::over(OwnedFd::from(ours), played).expect("a timer"),
            theirs,
        )
    }

    /// What `said`, told on a socket of its own, makes due.
    fn woken_by(said: &[u8]) -> Wake {
        let (mut kernel, theirs) = told();
        theirs.send(said).expect("sent");
        kernel.wait(&[], Some(Duration::ZERO)).expect("looked")
    }

    /// Verifies: REQ-OBSERVE-5. Technique: decision-table. Oracle: specification.
    /// Every rule of what an announcement makes due: a monitor's or a
    /// controller's change a round, its coming, going or moving a listing
    /// too; any other device's nothing; what is no announcement, or was
    /// lost, may have been a monitor's, and makes both due.
    #[test]
    fn an_announcement_makes_a_round_due_where_it_is_a_monitor_s_or_a_controller_s() {
        let monitor = "/devices/platform/nct6775.656/hwmon/hwmon2";
        assert_eq!(
            woken_by(&announcement(
                "change",
                monitor,
                "hwmon",
                &["NAME=fan1_alarm"]
            )),
            wake(true, false)
        );
        for action in ["add", "remove", "move"] {
            let said = announcement(action, "/devices/virtual/hwmon/hwmon9", "hwmon", &[]);
            assert_eq!(woken_by(&said), wake(true, true), "{action}");
        }
        assert_eq!(
            woken_by(&announcement(
                "add",
                "/devices/system/edac/mc/mc0",
                "mc0",
                &[]
            )),
            wake(true, true)
        );
        assert_eq!(
            woken_by(&announcement(
                "remove",
                "/devices/system/edac/mc/mc1/dimm3",
                "mc1",
                &[]
            )),
            wake(true, true)
        );
        assert_eq!(
            woken_by(&announcement(
                "change",
                "/devices/system/edac/mc",
                "edac",
                &[]
            )),
            wake(true, false)
        );
        assert_eq!(
            woken_by(&announcement("add", "/devices/system/edacs", "edac", &[])),
            wake(false, false)
        );
        assert_eq!(
            woken_by(&announcement(
                "bind",
                "/devices/virtual/hwmon/hwmon9",
                "hwmon",
                &[]
            )),
            wake(true, false)
        );
        assert_eq!(
            woken_by(&announcement(
                "change",
                "/devices/LNXSYSTM:00/BAT0",
                "power_supply",
                &[]
            )),
            wake(false, false)
        );
        assert_eq!(
            woken_by(&announcement(
                "add",
                "/devices/x",
                "hwmonitor",
                &["NAME=SUBSYSTEM=hwmon"]
            )),
            wake(false, false)
        );
        // Longer than any announcement, so lost, and no announcement of
        // the kernel's: either may have been a monitor's.
        assert_eq!(woken_by(&vec![b'x'; uevent::LONGEST + 1]), wake(true, true));
        assert_eq!(woken_by(b"libudev\0\xfe\xed"), wake(true, true));
        assert_eq!(woken_by(b"add@/devices/x\0"), wake(true, true));
    }

    /// Verifies: REQ-OBSERVE-5, REQ-NETLINK-13. Technique: scenario. Oracle: observation.
    /// A flood of announcements makes at most one round each [`SPACING`]:
    /// a monitor's makes one at once; a hundred more, sent just after it,
    /// make the next only once the spacing passed, and all of them that
    /// one; nothing is left for another.
    #[test]
    fn a_flood_of_announcements_makes_at_most_one_round_each_spacing() {
        let (mut kernel, theirs) = told();
        kernel.pace(None).expect("disarmed");
        let monitor = announcement("change", "/devices/virtual/hwmon/hwmon0", "hwmon", &[]);
        theirs.send(&monitor).expect("sent");
        assert_eq!(kernel.wait(&[], None).expect("woken"), wake(true, false));
        let first = Instant::now();
        for _ in 0..100 {
            theirs.send(&monitor).expect("sent");
        }
        assert_eq!(kernel.wait(&[], None).expect("woken"), wake(true, false));
        assert!(first.elapsed() >= SPACING, "{:?}", first.elapsed());
        // The spacing again, and a while past it: nothing more.
        let longest = SPACING + SPACING / 10;
        assert_eq!(
            kernel.wait(&[], Some(longest)).expect("looked"),
            wake(false, false)
        );
    }

    /// Verifies: REQ-OBSERVE-5. Technique: partition. Oracle: specification.
    /// A socket that ends, which a netlink socket never does, and one that
    /// cannot be read, end the wait with what they are.
    #[test]
    fn an_ended_or_failed_socket_ends_the_wait() {
        let (written, read) = UnixStream::pair().expect("a pair");
        written.shutdown(std::net::Shutdown::Write).expect("shut");
        let mut ended = Kernel::over(OwnedFd::from(read), played).expect("a timer");
        let failed = ended.wait(&[], None).expect_err("ended");
        assert!(matches!(failed, Error::Ended), "{failed:?}");
        assert_eq!(failed.to_string(), "the kernel's announcements ended");
        // A pipe with a byte in it: readable, and no socket.
        let (pipe, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"x").expect("written");
        let mut piped = Kernel::over(OwnedFd::from(pipe), played).expect("a timer");
        let failed = piped.wait(&[], None).expect_err("no socket");
        assert_eq!(
            failed.to_string(),
            "the kernel's announcements and the alarms could not be waited for"
        );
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
        let usb = announcement("add", "/devices/usb1", "usb", &[]);
        theirs
            .send(&announcement(
                "change",
                "/devices/virtual/hwmon/hwmon0",
                "hwmon",
                &[],
            ))
            .expect("sent");
        theirs.send(&usb).expect("sent");
        assert_eq!(kernel.wait(&[], None).expect("woken"), wake(true, false));
        theirs.send(&usb).expect("sent");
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

    /// Verifies: REQ-OBSERVE-5, REQ-SYSCALL-127. Technique: scenario. Oracle: observation.
    /// The watch's count of its wakes: a watch of the monitors and the
    /// controllers is not woken by a battery's announcements, however many:
    /// the kernel drops them before they are queued, by the filter the
    /// watch's socket is given. A hundred of a supply's are sent first, and
    /// the socket is seen to hold none of them; then the watch waits, and a
    /// monitor's comes: it wakes once, for the monitor's, where one
    /// supply's queued would have woken it before.
    #[test]
    fn a_battery_s_announcements_never_wake_the_watch() {
        let (ours, theirs) = UnixDatagram::pair().expect("a pair");
        ours.set_nonblocking(true).expect("not waiting");
        theirs.set_nonblocking(true).expect("not waiting");
        uevent::restrict(&ours, &WATCHED).expect("the watch's filter");
        let charge = announcement(
            "change",
            "/devices/LNXSYSTM:00/LNXSYBUS:00/PNP0C0A:00/power_supply/BAT0",
            "power_supply",
            &["POWER_SUPPLY_CAPACITY=87"],
        );
        for _ in 0..100 {
            theirs.send(&charge).expect("dropped before it was queued");
        }
        let held = ours.recv(&mut [0; 1]).expect_err("none queued").kind();
        assert_eq!(held, std::io::ErrorKind::WouldBlock);
        let mut kernel = Kernel::over(OwnedFd::from(ours), played).expect("a timer");
        // The wakes before the one that made a round due, of as many as a
        // supply's each could make: each would have been a supply's.
        let watching = std::thread::spawn(move || {
            (0..=100)
                .map(|_| kernel.wait(&[], Some(Timeout::Answer.duration())))
                .position(|woken| woken.expect("waited").round)
        });
        theirs
            .send(&announcement(
                "change",
                "/devices/virtual/hwmon/hwmon2",
                "hwmon",
                &[],
            ))
            .expect("sent");
        assert_eq!(watching.join().expect("the watch's thread"), Some(0));
    }

    /// Verifies: REQ-OBSERVE-5. Technique: partition. Oracle: observation.
    /// The kernel's own announcements are joined without privilege, the
    /// watch's filter taken.
    #[test]
    fn the_kernel_s_announcements_are_listened_to_without_privilege() {
        let mut kernel = Kernel::open().expect("listening");
        assert!(kernel.wait(&[], Some(Duration::ZERO)).is_ok());
        // Its clock, the waits' and the watch's: the monotonic one.
        let before = std::time::Instant::now();
        assert!(kernel.now() >= before);
    }
}
