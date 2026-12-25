// SPDX-License-Identifier: GPL-3.0-or-later

//! The signals a session takes and what they switch: the check of every
//! frame drawn ([`CHECK_SIGNAL`]), the frame records, which the log level
//! set at run time switches ([`log_level_signals`], decision 0256), and the
//! record of each frame while they are on ([`crate::frame_records`]); every
//! other signal asks the session to stop.

use atomos_event_loop::Signals;
use atomos_journal::Priority;
use atomos_syscall_process::process::Signal;

use super::{Error, Screen, Session};
use crate::frame_clock::Target;
use crate::frame_records;
use crate::logind::DeviceNumber;

/// The signal that switches the check of every frame drawn against it
/// drawn whole on, and off again ([`crate::compose`]): what the desktop's
/// QEMU tests send the compositor, as the person whose session it is.
pub const CHECK_SIGNAL: Signal = Signal::USR1;

/// SIGTERM, SIGINT and SIGHUP, which stop the session, and
/// [`CHECK_SIGNAL`] and the [`log_level_signals`], blocked in the calling
/// thread and read from a descriptor: made before any other thread starts
/// -- Mesa starts its own with the screen -- so that every thread inherits
/// the block, and no
/// signal can end the process by its default action or go unread. SIGHUP
/// is how a session ends as much as SIGTERM: logind's scope of a session
/// sends it right after SIGTERM (`SendSIGHUP=yes`), and its default action
/// ended the compositor before it could give anything back.
///
/// # Errors
///
/// When the signals cannot be blocked or their descriptor made.
pub fn signals() -> Result<Signals, Error> {
    let [debug, configured] = log_level_signals();
    Ok(Signals::new(&[
        Signal::TERM,
        Signal::INT,
        Signal::HUP,
        CHECK_SIGNAL,
        debug,
        configured,
    ])?)
}

/// The signals that set the compositor's log level as `systemd(1)` takes
/// them: `SIGRTMIN+22` to debug, which records its frames
/// ([`crate::frame_records`]), and `SIGRTMIN+23` back to the level
/// configured, info, which records nothing (decision 0256: a switch at run
/// time, as systemd's own services take one).
#[must_use]
pub fn log_level_signals() -> [Signal; 2] {
    [Signal::realtime(22), Signal::realtime(23)]
}

/// What came of a frame the clock dispatched ([`Session::frame`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Dispatched {
    /// Drawn from `started_us` and committed at `done_us`, in
    /// microseconds.
    Committed {
        /// When its drawing started.
        started_us: i64,
        /// When its commit was made.
        done_us: i64,
    },
    /// Nothing changed: nothing drawn or committed.
    Unchanged,
    /// Dropped: the screen is another session's.
    Dropped,
}

/// What the records took of a frame as it was dispatched
/// ([`Session::frame_begun`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Begun {
    /// Its head's CRTC's index.
    crtc: u32,
    /// Its head's GPU's device.
    device: Option<DeviceNumber>,
    /// When its clock was ready for it.
    ready_us: i64,
    /// When it was dispatched.
    dispatch_us: i64,
    /// The compositor thread's processor time then.
    thread_us: Option<i64>,
}

impl<S: Screen> Session<S> {
    /// What the records take of the frame of the head at `index` as it is
    /// dispatched at `now_us`, its clock ready at `ready_us`: read only
    /// while they are on, so that off a frame costs the test of a flag.
    pub(super) fn frame_begun(
        &self,
        index: usize,
        ready_us: Option<i64>,
        now_us: i64,
    ) -> Option<Begun> {
        if !self.frame_records.is_on() {
            return None;
        }
        // The screen's clock, the frames' own; where it cannot be read, the
        // turn's time, which the records may be a little early by.
        let dispatch_us = self.screen.now_us().unwrap_or(now_us);
        Some(Begun {
            crtc: self.heads[index].crtc,
            device: self.heads[index].device,
            ready_us: ready_us.unwrap_or(now_us),
            dispatch_us,
            thread_us: frame_records::thread_time_us(),
        })
    }

    /// Records the frame `begun` the clock aimed at `target`, as
    /// [`Session::frame`] said it went: drawn and committed, with its
    /// profile, or nothing changed; a frame dropped with the screen
    /// another session's is none ([`frame_records::FrameRecords`]).
    pub(super) fn record_frame(
        &mut self,
        begun: Option<Begun>,
        target: Target,
        dispatched: Dispatched,
    ) {
        let Some(begun) = begun else {
            return;
        };
        let (submit_us, profile) = match dispatched {
            Dispatched::Committed {
                started_us,
                done_us,
            } => {
                let cpu = atomos_syscall::thread::processor().ok();
                let profile = frame_records::Profile {
                    cpu,
                    run_us: frame_records::thread_time_us()
                        .zip(begun.thread_us)
                        .map(|(now, then)| now - then),
                    render_us: done_us - started_us,
                    cpu_khz: cpu.and_then(|cpu| self.clocks.cpu_khz(cpu)),
                    gpu_mhz: begun.device.and_then(|device| self.clocks.gpu_mhz(device)),
                };
                (Some(done_us), Some(profile))
            }
            Dispatched::Unchanged => (None, None),
            Dispatched::Dropped => return,
        };
        self.frame_records.dispatched(frame_records::Record {
            output: begun.crtc,
            frame: target.count,
            target_us: target.presentation_time_us,
            deadline_us: target.deadline_us,
            dispatch_us: begun.dispatch_us,
            lateness_us: begun.dispatch_us - begun.ready_us,
            cpu_us: submit_us.map_or(0, |submit_us| submit_us - begun.dispatch_us),
            submit_us,
            presented: None,
            missed: None,
            profile,
            unreported: false,
        });
    }

    /// Records the frame `frame` of the head at `index`, shown at `at_us`
    /// at the blank `sequence` its page flip reported, its fences saying
    /// the GPU finished it at `drawn_us`; shown without a flip's report,
    /// settled unreported ([`frame_records::FrameRecords`]).
    pub(super) fn record_presented(
        &mut self,
        index: usize,
        (frame, sequence, drawn_us): (u64, Option<u64>, Option<i64>),
        at_us: i64,
    ) {
        let crtc = self.heads[index].crtc;
        if let Some(sequence) = sequence {
            self.frame_records.presented(
                crtc,
                frame,
                frame_records::Shown {
                    // DRM's events count blanks in 32 bits.
                    sequence: u32::try_from(sequence & u64::from(u32::MAX)).unwrap_or(0),
                    time_us: at_us,
                    drawn_us,
                },
                self.heads[index].clock.refresh_interval_us(),
            );
        } else {
            self.frame_records.unreported(crtc, frame);
        }
    }

    /// Switches the frame records on or off -- the journal's debug
    /// priority asked for, or the level restored ([`log_level_signals`]) --
    /// and says so; off, what was kept first.
    pub fn set_frame_records(&mut self, on: bool) {
        if let Some(records) = self.frame_records.set(on) {
            self.said.push((Priority::Debug, records));
        }
        let now = if on {
            "on: each frame is said at debug priority"
        } else {
            "off"
        };
        self.said
            .push((Priority::Notice, format!("the frame records are {now}")));
    }

    /// Whether the frame records are on.
    #[must_use]
    pub const fn is_recording_frames(&self) -> bool {
        self.frame_records.is_on()
    }

    /// Does what `signal`, one of [`signals`], asks: the check switched
    /// ([`CHECK_SIGNAL`]), the log level set ([`log_level_signals`]), or
    /// the session asked to stop.
    pub fn signalled(&mut self, signal: Signal) {
        if signal == CHECK_SIGNAL {
            self.set_checking(!self.checking);
        } else if let Some(level) = log_level_signals()
            .iter()
            .position(|level| *level == signal)
        {
            self.set_frame_records(level == 0);
        } else {
            self.ask_to_stop(&signal.to_string());
        }
    }
}
