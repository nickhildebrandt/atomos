// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What the session says of an application's window shown the first time
//! (roadmap M22.32; desktop-quality SP-5): once the frame that first showed
//! it is presented -- the moment its client is answered the first
//! `wl_callback.done` of its first buffer, as the perf lab's `launch.py`
//! ends an app's start -- the window's process, the application's ID, the
//! presentation's time and the processor time the process had spent by
//! then, in one line:
//!
//! ```text
//! a window was first presented: process 1234, application org.example.App, at 5678901 us, after 234567 us of its processor time
//! ```
//!
//! The line is held to `data/first-presentation.said`, which the suites'
//! reader of it (`atomos_frametrace::suites::first_presented`) is held to
//! too.
//!
//! The time is the presentation's, in microseconds of `CLOCK_MONOTONIC`,
//! the clock systemd stamps a unit's `ExecMainStartTimestampMonotonic` by:
//! from that stamp to this one is the app's start, read from the
//! compositor's own record and not from the app's word. The processor time
//! is the process's `CLOCK_PROCESS_CPUTIME_ID`, read as the presentation is
//! handled: what the code spent to start, as CONTRIBUTING §5d rule 45
//! counts a budget, never the wall clock's waits. A process unknown -- a
//! client whose credentials the socket did not give -- says `process
//! unknown`, and a processor time unread says why.

use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;
use atomos_wayland::access::ClientAccess;
use atomos_wayland_server::Resource as _;

use super::{Screen, Session};
use crate::desktop::FirstShown;

/// What starts the line.
const SAID: &str = "a window was first presented: ";

impl<S: Screen> Session<S> {
    /// The applications' windows shown the first time since the last
    /// call, taken from the desktop with the frame callbacks the primary
    /// head's frame answers ([`Session::answered`]): drawn, found
    /// unchanged or the handover frame alone, the presentation that
    /// answers a window's first frame callback says its first
    /// presentation.
    pub(super) fn first_shown_taken(&mut self) -> Vec<FirstPresentation> {
        self.desktop
            .take_first_shown()
            .into_iter()
            .map(FirstPresentation::of)
            .collect()
    }

    /// Says each of `shown`, presented at `at_us`.
    pub(super) fn first_shown_presented(&mut self, shown: &[FirstPresentation], at_us: i64) {
        self.presented
            .extend(shown.iter().map(|window| window.said(at_us)));
    }

    /// The lines of the applications' windows' first presentations since
    /// the last call, taken: kept apart from [`Session::take_said`]'s, as a
    /// record of every window's start rather than a word of the session's
    /// own, and said at the journal's information priority by
    /// [`Session::say_said`].
    pub fn take_presented(&mut self) -> Vec<String> {
        std::mem::take(&mut self.presented)
    }
}

/// An application's window shown the first time, its process resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FirstPresentation {
    /// The window's client's process, where its socket said it.
    pid: Option<Pid>,
    /// The application's ID, where the window gave one.
    app_id: Option<String>,
}

impl FirstPresentation {
    /// `shown`, its client's process as the kernel named it when the
    /// client was taken in ([`ClientAccess::pid`]).
    pub(super) fn of(shown: FirstShown) -> Self {
        let pid = shown
            .surface
            .client()
            .and_then(|client| {
                client
                    .get_data::<ClientAccess>()
                    .and_then(ClientAccess::pid)
            })
            .and_then(Pid::from_raw);
        Self {
            pid,
            app_id: shown.app_id,
        }
    }

    /// The line said of it, presented at `at_us`: its process's processor
    /// time read now.
    pub(super) fn said(&self, at_us: i64) -> String {
        let spent = self.pid.map(|pid| {
            clock_gettime(ClockId::ProcessCpuTime(pid))
                .map(|time| time.tv_sec * 1_000_000 + time.tv_nsec / 1_000)
        });
        line(self.pid, self.app_id.as_deref(), at_us, spent)
    }
}

/// The line of a window of the process `pid` and the application
/// `app_id`, presented at `at_us`, the process having spent `spent`
/// microseconds of processor time, or its reading failed.
fn line(
    pid: Option<Pid>,
    app_id: Option<&str>,
    at_us: i64,
    spent: Option<Result<i64, Errno>>,
) -> String {
    let process = pid.map_or_else(
        || "unknown".to_owned(),
        |pid| pid.as_raw_nonzero().get().to_string(),
    );
    let application = app_id.filter(|id| !id.is_empty()).unwrap_or("unnamed");
    let processor = match spent {
        Some(Ok(micros)) => format!("after {micros} us of its processor time"),
        Some(Err(errno)) => format!("its processor time unread: {}", atomos_error::said(&errno)),
        None => "its processor time unknown".to_owned(),
    };
    format!("{SAID}process {process}, application {application}, at {at_us} us, {processor}")
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Pid;

    use super::{FirstPresentation, line};

    /// Verifies: M22.32 (desktop-quality SP-5's start, read from the
    /// compositor's record). Technique: partition -- a process known and
    /// its time read, its time unread, a process unknown; an ID given,
    /// empty and none. Oracle: specification -- the line the start suites
    /// read, `data/first-presentation.said`, which its reader
    /// (`atomos_frametrace::suites::first_presented`) is held to as well.
    #[test]
    fn a_first_presentation_is_said_with_its_process_its_application_and_its_times() {
        let pid = Pid::from_raw(1234);
        assert_eq!(
            line(pid, Some("org.example.App"), 5_678_901, Some(Ok(234_567))),
            include_str!("../../data/first-presentation.said").trim_end()
        );
        assert_eq!(
            line(pid, Some(""), 7, Some(Err(Errno::SRCH))),
            format!(
                "a window was first presented: process 1234, application unnamed, at 7 us, its \
                 processor time unread: {}",
                Errno::SRCH
            )
        );
        assert_eq!(
            line(None, None, 7, None),
            "a window was first presented: process unknown, application unnamed, at 7 us, its \
             processor time unknown"
        );
    }

    /// Verifies: M22.32 (the processor time a start spent, CONTRIBUTING
    /// §5d rule 45). Technique: state transition -- read, work done, read
    /// again. Oracle: invariant -- a process's processor time grows with
    /// the work it does and never passes what it reads of itself after.
    #[test]
    fn the_processor_time_said_is_the_process_s_own_as_the_presentation_is_handled() {
        let own = Pid::from_child(std::process::id()).expect("the test's own ID");
        let presented = FirstPresentation {
            pid: Some(own),
            app_id: Some("org.example.App".to_owned()),
        };
        let spent = |said: &str| -> i64 {
            said.split(", after ")
                .nth(1)
                .and_then(|rest| rest.strip_suffix(" us of its processor time"))
                .and_then(|micros| micros.parse().ok())
                .unwrap_or_else(|| panic!("{said}"))
        };
        let before = spent(&presented.said(1));
        let mut sum = 0_u64;
        for value in 0..20_000_000_u64 {
            sum = std::hint::black_box(sum.wrapping_add(value));
        }
        let after = spent(&presented.said(2));
        assert!(0 < before && before < after, "{before} then {after} us");
    }
}
