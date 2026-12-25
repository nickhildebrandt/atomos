// SPDX-License-Identifier: GPL-3.0-or-later

//! The compositor's frame records (desktop-quality FL-15): for each frame
//! its frame clock dispatched, when it was asked for and dispatched, how
//! long drawing it took, when it was committed -- or that nothing had
//! changed and nothing was committed --, and when the display showed it and
//! whether that was later than the blank it was aimed at. Kept only while
//! asked for, and said to the journal at debug priority (decision 0256:
//! a switch at run time, as systemd's own services take one), so that a
//! frame lost in a passage can be told apart: drawn too late, dispatched
//! too late, or a frame that changed nothing.
//!
//! **The switch** is systemd's own (`systemd(1)`, "Signals"): `SIGRTMIN+22`
//! sets the compositor's log level to debug, `SIGRTMIN+23` restores it to
//! its configured level, info, where nothing is recorded and what was kept
//! is said. Like the check's `SIGUSR1`, a signal reaches the compositor
//! from its own service manager, its person's processes or root only, as
//! the kernel's permission to signal says -- to the compositor alone:
//! `systemctl kill --kill-whom=main --signal=SIGRTMIN+22
//! atomos-desktop.service`, since the shell's components in the same unit
//! take the signal's default action, which ends a process. Off, the
//! records cost a test of a flag a frame.
//!
//! **The profile** of each frame drawn, which tells why a frame came late
//! where its times say only that it did: the processor it was drawn on --
//! a performance or an efficient core --, how much of the time between its
//! dispatch and its commit the compositor's thread ran on it (the rest it
//! waited: preempted, or blocked), how much of it was the drawing and the
//! commit, and the processor's and the GPU's clock as it was committed, as
//! `cpufreq` and i915 say them (`scaling_cur_freq`, `gt_act_freq_mhz`);
//! and when the GPU finished drawing it, as its buffer's fences said once it
//! was shown. Read only while the records are on: a call for the
//! processor, the thread's clock and two files of sysfs a frame.
//!
//! **The records** are FL-15's objects, one JSON object a line, in
//! `atomos-frametrace`'s definition (`compositor::Record`, which this copy
//! is held to by the compositor's tests), so that the harness holds them to
//! the kernel's trace of the same run (`cargo xtask frametrace compare`).
//! They hold times and counts alone: no window's title, no client, no
//! content. What this compositor does not know is written out as `null`:
//! a clock no driver says, a GPU's time where no fence said it,
//! the blank's sequence it aimed at, the GPU's time by a timer query, the
//! planes a frame was shown on and why an element was refused one (direct
//! scanout is roadmap M22.70). Each head's `output` is its CRTC's index, as
//! DRM's events name it ([`crate::session::Head::crtc`]).
//!
//! **Said** a line of the journal at a time, the compositor's only lines at
//! debug priority: once [`BOUND`] frames are kept, those whose fate is
//! known, the frames still on their way kept for the next line -- all of
//! them where [`BOUND`] are on their way, which a screen that never shows
//! them would hold for ever --; and everything kept when the records are
//! switched off or the session gives its screen up. So the memory they
//! hold is bounded, a line stays far below the journal's length of a
//! message (48 KiB), at 60 Hz about a line a second, far below its rate of
//! a line's entries, and no frame is left out. `journalctl
//! --unit=atomos-desktop.service _EXE=/usr/lib/atomos/atomos-compositor
//! --priority=debug..debug --output=cat` reads them as the harness takes
//! them.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_syscall::time::{ClockId, clock_gettime};

use crate::logind::DeviceNumber;
use crate::statistics::is_late;

/// The most frames kept before they are said: a second at 60 Hz, four
/// passages of the desktop's one duration.
pub const BOUND: usize = 64;

/// A frame's presentation, as its page flip reported it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shown {
    /// The blank it latched at: the low 32 bits of the output's vertical
    /// retrace counter, as DRM's events give it.
    pub sequence: u32,
    /// The blank's time, in microseconds of `CLOCK_MONOTONIC`.
    pub time_us: i64,
    /// When the GPU finished drawing it, as its buffer's fences said.
    pub drawn_us: Option<i64>,
}

/// How a frame drawn was drawn ([module docs](self)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    /// The processor its commit was made on.
    pub cpu: Option<u32>,
    /// How long the compositor's thread ran from its dispatch to its
    /// commit, in microseconds.
    pub run_us: Option<i64>,
    /// How long its drawing and commit took, in microseconds: the rest of
    /// its processor's time readied the desktop's frame.
    pub render_us: i64,
    /// The processor's clock as it was committed, in kHz.
    pub cpu_khz: Option<u32>,
    /// The GPU's clock as it was committed, in MHz.
    pub gpu_mhz: Option<u32>,
}

/// One frame's record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    /// The head's CRTC's index.
    pub output: u32,
    /// The frame clock's count.
    pub frame: u64,
    /// The presentation it aimed at, where the clock aimed at one.
    pub target_us: Option<i64>,
    /// By when it had to be submitted, where the clock said.
    pub deadline_us: Option<i64>,
    /// When it was dispatched.
    pub dispatch_us: i64,
    /// How far after the clock's ready time it was dispatched.
    pub lateness_us: i64,
    /// How long drawing and committing it took on the processor.
    pub cpu_us: i64,
    /// When its commit was submitted; none where nothing changed and
    /// nothing was committed.
    pub submit_us: Option<i64>,
    /// Its presentation, once its flip reported it.
    pub presented: Option<Shown>,
    /// Whether it was shown later than the blank it aimed at, once shown.
    pub missed: Option<bool>,
    /// How it was drawn, where it was.
    pub profile: Option<Profile>,
    /// Its presentation will never be reported: its monitor went before
    /// it was shown, or its screen shows frames without page flips.
    pub unreported: bool,
}

impl Record {
    /// Whether its fate is known: nothing was committed, it was shown, or
    /// that will never be reported.
    const fn is_settled(&self) -> bool {
        self.submit_us.is_none() || self.presented.is_some() || self.unreported
    }

    /// The record as FL-15's JSON object, its fields in their order, each
    /// one written, `null` where unknown.
    #[must_use]
    pub fn json(&self) -> String {
        let presented = self.presented.map_or_else(
            || "null".to_owned(),
            |shown| {
                format!(
                    "{{\"sequence\":{},\"time_us\":{},\"vsync\":true,\"zero_copy\":false}}",
                    shown.sequence, shown.time_us
                )
            },
        );
        let profile = self.profile.map_or_else(
            || "null".to_owned(),
            |profile| {
                format!(
                    "{{\"cpu\":{},\"run_us\":{},\"render_us\":{},\"cpu_khz\":{},\"gpu_mhz\":{}}}",
                    or_null(profile.cpu),
                    or_null(profile.run_us),
                    profile.render_us,
                    or_null(profile.cpu_khz),
                    or_null(profile.gpu_mhz),
                )
            },
        );
        format!(
            "{{\"output\":{},\"frame\":{},\"target_sequence\":null,\"target_us\":{},\
             \"deadline_us\":{},\"dispatch_us\":{},\"lateness_us\":{},\"cpu_us\":{},\
             \"gpu_us\":null,\"submit_us\":{},\"drawn_us\":{},\"presented\":{presented},\
             \"missed\":{},\"planes\":null,\"rejected\":null,\"profile\":{profile}}}",
            self.output,
            self.frame,
            or_null(self.target_us),
            or_null(self.deadline_us),
            self.dispatch_us,
            self.lateness_us,
            self.cpu_us,
            or_null(self.submit_us),
            or_null(self.presented.and_then(|shown| shown.drawn_us)),
            or_null(self.missed),
        )
    }
}

/// `value` as JSON writes it, `null` where there is none.
fn or_null(value: Option<impl std::fmt::Display>) -> String {
    value.map_or_else(|| "null".to_owned(), |value| format!("{value}"))
}

/// Where a profile's clocks are read: sysfs, under its root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clocks {
    root: PathBuf,
}

impl Clocks {
    /// The machine's own, under `/sys`.
    #[must_use]
    pub fn of_the_machine() -> Self {
        Self::under(Path::new("/sys"))
    }

    /// Those of a sysfs mounted at `root`.
    #[must_use]
    pub fn under(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
        }
    }

    /// The clock of the processor `cpu`, in kHz, as `cpufreq` says it:
    /// `intel_pstate` its average since the scheduler's last tick there.
    #[must_use]
    pub fn cpu_khz(&self, cpu: u32) -> Option<u32> {
        number(&self.root.join(format!(
            "devices/system/cpu/cpu{cpu}/cpufreq/scaling_cur_freq"
        )))
    }

    /// The actual clock of the GPU of the DRM device `device`, in MHz, as
    /// i915 says it; none of another driver.
    #[must_use]
    pub fn gpu_mhz(&self, device: DeviceNumber) -> Option<u32> {
        number(&self.root.join(format!(
            "dev/char/{}:{}/gt_act_freq_mhz",
            device.major, device.minor
        )))
    }
}

/// The number a file of sysfs holds, where it holds one.
fn number(path: &Path) -> Option<u32> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// The processor time the calling thread has run, in microseconds.
#[must_use]
pub fn thread_time_us() -> Option<i64> {
    let thread = atomos_syscall::thread::gettid().ok()?;
    let time = clock_gettime(ClockId::ThreadCpuTime(thread)).ok()?;
    Some(time.tv_sec * 1_000_000 + time.tv_nsec / 1_000)
}

/// The frames recorded since they were last said, while recording is on.
#[derive(Debug, Default)]
pub struct FrameRecords {
    on: bool,
    kept: Vec<Record>,
}

impl FrameRecords {
    /// Records nothing until switched on.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            on: false,
            kept: Vec::new(),
        }
    }

    /// Whether frames are recorded.
    #[must_use]
    pub const fn is_on(&self) -> bool {
        self.on
    }

    /// Switches recording on or off: off, what was kept, to say
    /// ([`FrameRecords::take_said`]).
    pub fn set(&mut self, on: bool) -> Option<String> {
        self.on = on;
        if on { None } else { self.take_said(true) }
    }

    /// A frame dispatched, as far as it is known as it is drawn: kept
    /// while recording is on.
    pub fn dispatched(&mut self, record: Record) {
        if self.on {
            self.kept.push(record);
        }
    }

    /// The frame `frame` of the head `output`, refreshing every
    /// `refresh_us`, was shown at `shown`: missed where half a refresh or
    /// more after the blank it aimed at, as the statistics count a frame
    /// late -- also a frame the clock aimed at the next blank at once after
    /// an idle screen, which they do not count.
    pub fn presented(&mut self, output: u32, frame: u64, shown: Shown, refresh_us: i64) {
        if let Some(record) = self.on_its_way(output, frame) {
            record.presented = Some(shown);
            record.missed = Some(
                record
                    .target_us
                    .is_some_and(|target_us| is_late(target_us, shown.time_us, refresh_us)),
            );
        }
    }

    /// The presentation of the frame `frame` of the head of CRTC `output`
    /// will never be reported: its monitor went before it was shown, or a
    /// screen without page flips showed it. Settled so, it is never taken
    /// for a later frame of its count -- a head laid out anew on the CRTC
    /// counts its frames from the start again.
    pub fn unreported(&mut self, output: u32, frame: u64) {
        if let Some(record) = self.on_its_way(output, frame) {
            record.unreported = true;
        }
    }

    /// The record of the frame `frame` of the head of CRTC `output` that
    /// is on its way: neither shown nor settled unreported.
    fn on_its_way(&mut self, output: u32, frame: u64) -> Option<&mut Record> {
        self.kept.iter_mut().find(|record| {
            record.output == output
                && record.frame == frame
                && record.presented.is_none()
                && !record.unreported
        })
    }

    /// The records to say, one JSON object a line, taken: every one kept
    /// where `all` are asked; else, once [`BOUND`] are kept, those whose
    /// fate is known, the frames still on their way kept -- unless
    /// [`BOUND`] are: then all. `None` where nothing is to be said.
    pub fn take_said(&mut self, all: bool) -> Option<String> {
        if self.kept.is_empty() || !(all || self.kept.len() >= BOUND) {
            return None;
        }
        let (mut said, kept): (Vec<Record>, Vec<Record>) = std::mem::take(&mut self.kept)
            .into_iter()
            .partition(|record| all || record.is_settled());
        if kept.len() >= BOUND {
            said.extend(kept);
        } else {
            self.kept = kept;
        }
        let mut lines = String::new();
        for record in &said {
            let _ = writeln!(lines, "{}", record.json());
        }
        lines.pop();
        Some(lines)
    }
}

#[cfg(test)]
mod tests {
    use super::{BOUND, Clocks, FrameRecords, Profile, Record, Shown, thread_time_us};
    use crate::logind::DeviceNumber;

    /// The frame `frame` of head 0, dispatched `frame` refreshes of 60 Hz
    /// in and aimed at the next blank, drawn and committed where
    /// `committed`.
    fn frame(frame: u64, committed: bool) -> Record {
        let at_us = i64::try_from(frame).expect("small") * 16_667;
        Record {
            output: 0,
            frame,
            target_us: Some(at_us + 16_667),
            deadline_us: Some(at_us + 16_000),
            dispatch_us: at_us,
            lateness_us: 40,
            cpu_us: 2_100,
            submit_us: committed.then_some(at_us + 2_100),
            presented: None,
            missed: None,
            profile: None,
            unreported: false,
        }
    }

    #[test]
    fn nothing_is_kept_while_off_and_what_was_kept_is_said_when_switched_off() {
        let mut records = FrameRecords::new();
        assert!(!records.is_on());
        records.dispatched(frame(1, true));
        assert_eq!(records.take_said(true), None);
        assert_eq!(records.set(true), None);
        assert!(records.is_on());
        records.dispatched(frame(2, true));
        assert_eq!(records.take_said(false), None);
        assert_eq!(records.set(false), Some(frame(2, true).json()));
        assert_eq!(records.set(false), None);
        assert_eq!(records.set(true), None);
        assert_eq!(records.take_said(true), None);
    }

    #[test]
    fn a_frame_is_written_as_fl_15_s_object_with_every_field() {
        let mut shown = frame(3, true);
        shown.presented = Some(Shown {
            sequence: 4_000_000_001,
            time_us: 66_668,
            drawn_us: Some(60_000),
        });
        shown.missed = Some(true);
        shown.profile = Some(Profile {
            cpu: Some(9),
            run_us: Some(1_800),
            render_us: 1_200,
            cpu_khz: Some(400_000),
            gpu_mhz: Some(1_250),
        });
        assert_eq!(
            shown.json(),
            "{\"output\":0,\"frame\":3,\"target_sequence\":null,\"target_us\":66668,\
             \"deadline_us\":66001,\"dispatch_us\":50001,\"lateness_us\":40,\"cpu_us\":2100,\
             \"gpu_us\":null,\"submit_us\":52101,\"drawn_us\":60000,\"presented\":\
             {\"sequence\":4000000001,\"time_us\":66668,\"vsync\":true,\"zero_copy\":false},\
             \"missed\":true,\"planes\":null,\"rejected\":null,\"profile\":{\"cpu\":9,\
             \"run_us\":1800,\"render_us\":1200,\"cpu_khz\":400000,\"gpu_mhz\":1250}}"
        );
        // A profile's clocks and processor that nothing said are null.
        shown.profile = Some(Profile {
            cpu: None,
            run_us: None,
            render_us: 1_200,
            cpu_khz: None,
            gpu_mhz: None,
        });
        assert!(
            shown.json().ends_with(
                "\"profile\":{\"cpu\":null,\"run_us\":null,\"render_us\":1200,\
                 \"cpu_khz\":null,\"gpu_mhz\":null}}"
            ),
            "{}",
            shown.json()
        );
        let mut unchanged = frame(4, false);
        unchanged.target_us = None;
        unchanged.deadline_us = None;
        assert_eq!(
            unchanged.json(),
            "{\"output\":0,\"frame\":4,\"target_sequence\":null,\"target_us\":null,\
             \"deadline_us\":null,\"dispatch_us\":66668,\"lateness_us\":40,\"cpu_us\":2100,\
             \"gpu_us\":null,\"submit_us\":null,\"drawn_us\":null,\"presented\":null,\
             \"missed\":null,\"planes\":null,\"rejected\":null,\"profile\":null}"
        );
    }

    #[test]
    fn each_frame_is_said_with_its_presentation_and_whether_it_missed_its_blank() {
        let mut records = FrameRecords::new();
        records.set(true);
        records.dispatched(frame(1, false));
        records.dispatched(frame(2, true));
        records.dispatched(frame(3, true));
        let mut untargeted = frame(4, true);
        untargeted.target_us = None;
        records.dispatched(untargeted);
        // Frame 2 shown at its blank, 3 at half a refresh past its, 4,
        // aimed at none, two refreshes after its dispatch; and another
        // head's frame of the same count, which is not this one.
        let at = |time_us: i64| Shown {
            sequence: 7,
            time_us,
            drawn_us: None,
        };
        records.presented(0, 2, at(50_001), 16_667);
        records.presented(0, 3, at(66_668 + 8_333), 16_667);
        records.presented(0, 4, at(100_002), 16_667);
        records.presented(1, 2, at(1), 16_667);
        let said = records.take_said(true).expect("said");
        let shown = |number: u64, time_us: i64, missed: bool| {
            let mut drawn = frame(number, true);
            drawn.presented = Some(at(time_us));
            drawn.missed = Some(missed);
            drawn
        };
        let mut never_aimed = shown(4, 100_002, false);
        never_aimed.target_us = None;
        assert_eq!(
            said.lines().collect::<Vec<&str>>(),
            [
                frame(1, false).json(),
                shown(2, 50_001, false).json(),
                shown(3, 66_668 + 8_333, true).json(),
                never_aimed.json(),
            ]
        );
        assert_eq!(records.take_said(true), None);
    }

    #[test]
    fn at_the_bound_the_frames_whose_fate_is_known_are_said_and_those_on_their_way_kept() {
        let mut records = FrameRecords::new();
        records.set(true);
        let count = u64::try_from(BOUND).expect("small");
        for index in 0..count {
            records.dispatched(frame(index, true));
            if index + 1 < count {
                records.presented(
                    0,
                    index,
                    Shown {
                        sequence: 1,
                        time_us: 1,
                        drawn_us: None,
                    },
                    16_667,
                );
            }
        }
        let said = records.take_said(false).expect("said at the bound");
        assert_eq!(said.lines().count(), BOUND - 1);
        // The last frame, still on its way, is said with the next line.
        let rest = records.take_said(true).expect("its line");
        assert_eq!(rest, frame(count - 1, true).json());
    }

    #[test]
    fn at_the_bound_with_every_frame_on_its_way_all_are_said_and_none_waits_for_ever() {
        let mut records = FrameRecords::new();
        records.set(true);
        for index in 0..u64::try_from(BOUND).expect("small") {
            records.dispatched(frame(index, true));
        }
        assert_eq!(
            records.take_said(false).map(|said| said.lines().count()),
            Some(BOUND)
        );
        assert_eq!(records.take_said(true), None);
    }

    #[test]
    fn a_frame_whose_monitor_went_is_never_taken_for_a_later_frame_of_its_count() {
        // Technique: state transition -- a head laid out anew on the same
        // CRTC, its clock counting from nought again; oracle: the frames the
        // test showed.
        let mut records = FrameRecords::new();
        records.set(true);
        records.dispatched(frame(5, true));
        records.unreported(0, 5);
        // The new head's own frame 5, and another head's, which is not it.
        records.dispatched(frame(5, true));
        records.unreported(1, 5);
        let shown = Shown {
            sequence: 3,
            time_us: 100_002,
            drawn_us: Some(95_000),
        };
        records.presented(0, 5, shown, 16_667);
        // Shown once, a frame is not shown again.
        records.presented(
            0,
            5,
            Shown {
                sequence: 4,
                time_us: 116_669,
                drawn_us: None,
            },
            16_667,
        );
        let mut gone = frame(5, true);
        gone.unreported = true;
        let mut later = frame(5, true);
        later.presented = Some(shown);
        later.missed = Some(false);
        let said = records.take_said(true).expect("said");
        assert_eq!(
            said.lines().collect::<Vec<&str>>(),
            [gone.json(), later.json()]
        );
        assert!(gone.json().contains("\"presented\":null"), "{said}");
    }

    #[test]
    fn at_the_bound_a_frame_whose_presentation_will_never_be_reported_is_said() {
        let mut records = FrameRecords::new();
        records.set(true);
        for index in 0..u64::try_from(BOUND).expect("small") {
            records.dispatched(frame(index, true));
        }
        records.unreported(0, 0);
        records.presented(
            0,
            1,
            Shown {
                sequence: 1,
                time_us: 1,
                drawn_us: None,
            },
            16_667,
        );
        let said = records.take_said(false).expect("said at the bound");
        assert_eq!(said.lines().count(), 2);
    }

    #[test]
    fn the_clocks_are_read_as_cpufreq_and_i915_say_them_and_none_where_nothing_does() {
        // Technique: partition -- a processor and a GPU that say their
        // clocks, one that says nothing, one that says no number; oracle:
        // the files written.
        let root = tempfile::tempdir().expect("a directory");
        let write = |path: &str, text: &str| {
            let path = root.path().join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        };
        write(
            "devices/system/cpu/cpu3/cpufreq/scaling_cur_freq",
            "2400000\n",
        );
        write(
            "devices/system/cpu/cpu4/cpufreq/scaling_cur_freq",
            "unknown\n",
        );
        write("dev/char/226:1/gt_act_freq_mhz", "1300\n");
        let clocks = Clocks::under(root.path());
        assert_eq!(clocks.cpu_khz(3), Some(2_400_000));
        assert_eq!(clocks.cpu_khz(4), None);
        assert_eq!(clocks.cpu_khz(5), None);
        let card = |minor| DeviceNumber { major: 226, minor };
        assert_eq!(clocks.gpu_mhz(card(1)), Some(1_300));
        assert_eq!(clocks.gpu_mhz(card(0)), None);
        assert_eq!(
            Clocks::of_the_machine(),
            Clocks::under(std::path::Path::new("/sys"))
        );
    }

    #[test]
    fn a_thread_s_time_moves_by_its_work_alone() {
        // Technique: property; oracle: CLOCK_THREAD_CPUTIME_ID's definition
        // -- a thread blocked spends none of it, a thread at work does.
        /// Works until the calling thread's time has moved 20 ms, which a
        /// scheduler that gives it a processor at all lets it within the
        /// harness's patience for something running here.
        fn worked() {
            let from = thread_time_us().expect("its time");
            let started = std::time::Instant::now();
            let mut spun = 0_u64;
            while thread_time_us().expect("its time") - from < 20_000 {
                spun = std::hint::black_box(spun.wrapping_add(1));
                assert!(
                    started.elapsed() < atomos_testkit::timeout::Timeout::Answer.duration(),
                    "{spun}"
                );
            }
        }
        // Blocked on another thread's work, this one's time stays.
        let before = thread_time_us().expect("its time");
        std::thread::spawn(worked).join().expect("it worked");
        let joined = thread_time_us().expect("its time");
        assert!(joined - before < 10_000, "{before} {joined}");
        // At work, it moves.
        worked();
        assert!(thread_time_us().expect("its time") - joined >= 20_000);
    }
}
