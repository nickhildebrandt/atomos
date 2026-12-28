// SPDX-License-Identifier: GPL-3.0-or-later

//! Each frame's record, said at debug priority (decision 0256, amended
//! 2026-12-25; roadmap M22.401): so that a frame lost in a passage can be
//! told apart -- drawn too late, dispatched too late, shown late after a
//! commit in time, or a frame that changed nothing --, each frame the
//! frame clocks dispatch is said whole while detail is asked for: FL-15's
//! object, one JSON object a line, in `atomos-compositor-interface`'s
//! definition (`frame_record::Record`, which this writer is held to by
//! the compositor's tests), so that the harness holds it to the kernel's trace
//! of the same run (`cargo xtask frametrace compare`). It holds times and
//! counts alone: no window's title, no client, no content. What the
//! compositor does not know is written out as `null`: the blank's sequence
//! a frame aimed at, the GPU's time by a timer query, the planes a frame
//! was shown on and why an element was refused one (direct scan-out is
//! roadmap M22.70). An output is named by its CRTC's index, as DRM's events
//! name it ([`crate::session::Head::crtc`]).
//!
//! - *The ask* is made once, at the compositor's start: its first words'
//!   `--frame-records`, which a test image's drop-in of its unit gives and
//!   the shipped unit never does. No signal switches it while the
//!   compositor runs (the coordinator's ruling of 2026-12-27,
//!   D-20261224-1421); systemd's `DEBUG_INVOCATION`, read by the one level
//!   gate of `atomos-journal`, takes the argument's place (roadmap M7.73).
//!   Not asked, a frame costs the test of a flag: nothing of [`Detail`] is
//!   read.
//! - *The profile* of each frame drawn ([`Profile`]) tells why a frame
//!   came late where its times say only that it did: the processor it was
//!   drawn on -- a performance or an efficient core --, how much of the
//!   time between its dispatch and its commit the compositor's thread ran
//!   (the rest it waited: preempted, or blocked), how much of it the
//!   drawing and the commit took, and the processor's and the GPU's clock
//!   as it was committed, as `cpufreq` and i915 say them
//!   (`scaling_cur_freq`, `gt_act_freq_mhz`; [`Clocks`]).
//! - *Said* as each frame's fate is known -- shown, nothing to commit,
//!   or its presentation never to be reported: its monitor gone, its
//!   frame held for its blank dropped with the screen another session's
//!   (a frame refused as it is drawn has no record: nothing of it was
//!   committed) --, a line of the journal for every [`BOUND`] of them,
//!   the compositor's only lines at debug priority; and what is kept as
//!   detail is switched off and as the session gives its screen up, the
//!   frames still on their way then said unreported. So the memory they
//!   hold is bounded, a line stays far below the journal's length of a
//!   message (48 KiB) -- at 60 Hz about a line a second, far below its
//!   rate of a line's entries --, a frame on its way is kept with the
//!   frame alone, never in a second list, and no frame is left out. How
//!   they are switched and read: [the module's docs](super).

use std::path::{Path, PathBuf};

use atomos_syscall::time::{ClockId, clock_gettime};

use super::Drawn;
use crate::logind::DeviceNumber;

/// The most frames' records kept before they are said as a line of the
/// journal: a second at 60 Hz, four passages of the desktop's one
/// duration.
pub const BOUND: usize = 64;

/// What a frame's record holds beside its drawing while detail is asked
/// for (FL-15): what its clock aimed it at, and when and how late it was
/// dispatched; and of a frame drawn, its [`Profile`]. Read only then, so
/// that a frame costs the test of a flag otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Detail {
    /// Its output's CRTC's index ([`crate::session::Head::crtc`]).
    pub output: u32,
    /// The frame clock's count of it.
    pub count: u64,
    /// The presentation it aimed at, where the clock aimed at one.
    pub target_us: Option<i64>,
    /// By when it had to be committed, where the clock said.
    pub deadline_us: Option<i64>,
    /// When it was dispatched.
    pub dispatch_us: i64,
    /// How far after its clock's ready time it was dispatched: the
    /// wake-up's lateness, or its head busy with a cursor's flip.
    pub lateness_us: i64,
    /// The compositor's thread's processor time as it was dispatched, where
    /// it could be read: its profile's `run_us` counts from it.
    pub thread_us: Option<i64>,
    /// How it was drawn, once it was; none where nothing changed.
    pub profile: Option<Profile>,
}

/// How a frame drawn was drawn ([module docs](super)).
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

/// How a frame's record settled, for its line: committed and shown at
/// the blank `sequence` at `at_us`, whether later than the blank it aimed
/// at; committed and never to be shown; or nothing committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Settled {
    /// Shown, at the blank and the time its flip said, missed or not.
    Shown {
        drawn: Drawn,
        sequence: u64,
        at_us: i64,
        zero_copy: bool,
        missed: bool,
    },
    /// Committed, its presentation not reported: its monitor went, its
    /// screen another session's dropped it, its screen shows frames without
    /// page flips, or detail was switched off before it was shown.
    Unreported(Drawn),
    /// Nothing changed: nothing drawn or committed.
    Unchanged,
}

/// FL-15's object of the frame `detail` settled as `settled`, its fields
/// in their order, each one written, `null` where unknown; `alone`, the
/// leads to their latches of the pointer's moves committed alone on its
/// output since its line before after they were left to a frame, `null`
/// where there were none.
pub(super) fn line(detail: &Detail, settled: Settled, alone: &[i64]) -> String {
    let (drawn, presented, missed) = match settled {
        Settled::Shown {
            drawn,
            sequence,
            at_us,
            zero_copy,
            missed,
        } => (
            Some(drawn),
            // DRM's events count blanks in 32 bits.
            format!(
                "{{\"sequence\":{},\"time_us\":{at_us},\"vsync\":true,\"zero_copy\":{zero_copy}}}",
                sequence & u64::from(u32::MAX)
            ),
            Some(missed),
        ),
        Settled::Unreported(drawn) => (Some(drawn), "null".to_owned(), None),
        Settled::Unchanged => (None, "null".to_owned(), None),
    };
    let submit_us = drawn.map(|drawn| drawn.committed_us);
    let profile = detail.profile.map_or_else(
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
    let alone = if alone.is_empty() {
        "null".to_owned()
    } else {
        format!(
            "[{}]",
            alone
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    format!(
        "{{\"output\":{},\"frame\":{},\"target_sequence\":null,\"target_us\":{},\
         \"deadline_us\":{},\"dispatch_us\":{},\"lateness_us\":{},\"cpu_us\":{},\
         \"gpu_us\":null,\"submit_us\":{},\"drawn_us\":{},\"presented\":{presented},\
         \"missed\":{},\"planes\":null,\"rejected\":null,\"profile\":{profile},\
         \"pointer_alone_us\":{alone}}}",
        detail.output,
        detail.count,
        or_null(detail.target_us),
        or_null(detail.deadline_us),
        detail.dispatch_us,
        detail.lateness_us,
        submit_us.map_or(0, |submit_us| submit_us - detail.dispatch_us),
        or_null(submit_us),
        or_null(drawn.and_then(|drawn| drawn.fenced_us)),
        or_null(missed),
    )
}

/// `value` as JSON writes it, `null` where there is none.
fn or_null(value: Option<impl std::fmt::Display>) -> String {
    value.map_or_else(|| "null".to_owned(), |value| format!("{value}"))
}

#[cfg(test)]
pub(super) mod tests {
    use super::{Clocks, Detail, Profile, Settled, line, thread_time_us};
    use crate::frame_record::{Carried, Drawn};
    use crate::logind::DeviceNumber;

    /// The detail of the frame `count` of the first output, dispatched
    /// `count` refreshes of 60 Hz in, 40 us after its clock was ready, and
    /// aimed at the next blank.
    pub(in crate::frame_record) fn detail(count: u64) -> Detail {
        let at_us = i64::try_from(count).expect("small") * 16_667;
        Detail {
            output: 0,
            count,
            target_us: Some(at_us + 16_667),
            deadline_us: Some(at_us + 16_000),
            dispatch_us: at_us,
            lateness_us: 40,
            thread_us: None,
            profile: None,
        }
    }

    /// The frame of `detail` drawn and committed 2.1 ms after its dispatch.
    pub(in crate::frame_record) fn drawn_of(detail: Detail) -> Drawn {
        Drawn {
            carried: Carried {
                changed_us: detail.dispatch_us,
                budget_us: 0,
            },
            started_us: detail.dispatch_us + 900,
            committed_us: detail.dispatch_us + 2_100,
            failed: false,
            fenced_us: None,
            detail: Some(detail),
        }
    }

    /// Verifies: FL-15. Technique: partition. Oracle: specification -- the
    /// fields of `atomos-compositor-interface`'s definition, in its order.
    ///
    /// A frame shown, one never shown and one that changed nothing are
    /// written with every field, `null` where unknown.
    #[test]
    fn a_frame_is_written_as_fl_15_s_object_with_every_field() {
        let mut aimed = detail(3);
        aimed.profile = Some(Profile {
            cpu: Some(9),
            run_us: Some(1_800),
            render_us: 1_200,
            cpu_khz: Some(400_000),
            gpu_mhz: Some(1_250),
        });
        let mut drawn = drawn_of(aimed);
        drawn.fenced_us = Some(60_000);
        let shown = Settled::Shown {
            drawn,
            sequence: (1 << 32) + 4_000_000_001,
            at_us: 66_668,
            zero_copy: false,
            missed: true,
        };
        assert_eq!(
            line(&aimed, shown, &[]),
            "{\"output\":0,\"frame\":3,\"target_sequence\":null,\"target_us\":66668,\
             \"deadline_us\":66001,\"dispatch_us\":50001,\"lateness_us\":40,\"cpu_us\":2100,\
             \"gpu_us\":null,\"submit_us\":52101,\"drawn_us\":60000,\"presented\":\
             {\"sequence\":4000000001,\"time_us\":66668,\"vsync\":true,\"zero_copy\":false},\
             \"missed\":true,\"planes\":null,\"rejected\":null,\"profile\":{\"cpu\":9,\
             \"run_us\":1800,\"render_us\":1200,\"cpu_khz\":400000,\"gpu_mhz\":1250},\
             \"pointer_alone_us\":null}"
        );
        // A frame that showed a client's buffer as it is says so (M22.70).
        let scanned = Settled::Shown {
            drawn,
            sequence: 4,
            at_us: 66_668,
            zero_copy: true,
            missed: false,
        };
        assert!(
            line(&aimed, scanned, &[]).contains("\"vsync\":true,\"zero_copy\":true}"),
            "the record of a scanned-out frame"
        );
        // A profile's clocks and processor that nothing said are null.
        aimed.profile = Some(Profile {
            cpu: None,
            run_us: None,
            render_us: 1_200,
            cpu_khz: None,
            gpu_mhz: None,
        });
        let unshown = line(&aimed, Settled::Unreported(drawn_of(aimed)), &[]);
        assert!(
            unshown.ends_with(
                "\"submit_us\":52101,\"drawn_us\":null,\"presented\":null,\"missed\":null,\
                 \"planes\":null,\"rejected\":null,\"profile\":{\"cpu\":null,\"run_us\":null,\
                 \"render_us\":1200,\"cpu_khz\":null,\"gpu_mhz\":null},\
                 \"pointer_alone_us\":null}"
            ),
            "{unshown}"
        );
        let mut unchanged = detail(4);
        unchanged.target_us = None;
        unchanged.deadline_us = None;
        assert_eq!(
            line(&unchanged, Settled::Unchanged, &[]),
            "{\"output\":0,\"frame\":4,\"target_sequence\":null,\"target_us\":null,\
             \"deadline_us\":null,\"dispatch_us\":66668,\"lateness_us\":40,\"cpu_us\":0,\
             \"gpu_us\":null,\"submit_us\":null,\"drawn_us\":null,\"presented\":null,\
             \"missed\":null,\"planes\":null,\"rejected\":null,\"profile\":null,\
             \"pointer_alone_us\":null}"
        );
        // The pointer's moves committed alone since the output's line
        // before, after they were left to a frame: their leads, in order
        // (decision 0289, amended 2026-12-28).
        assert!(
            line(&unchanged, Settled::Unchanged, &[1_210, 1_650])
                .ends_with("\"profile\":null,\"pointer_alone_us\":[1210,1650]}")
        );
    }

    /// Verifies: FL-15. Technique: partition -- a processor and a GPU that
    /// say their clocks, one that says nothing, one that says no number.
    /// Oracle: the files written.
    #[test]
    fn the_clocks_are_read_as_cpufreq_and_i915_say_them_and_none_where_nothing_does() {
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

    /// Verifies: FL-15. Technique: property. Oracle: specification --
    /// `CLOCK_THREAD_CPUTIME_ID`'s definition: a thread blocked spends none
    /// of it, a thread at work does.
    #[test]
    fn a_thread_s_time_moves_by_its_work_alone() {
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
