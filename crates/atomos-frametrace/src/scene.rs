// SPDX-License-Identifier: Apache-2.0

//! Scenes written as the kernel writes a trace (Linux 6.12's
//! `trace_output.c`), for the tests of the harness and of the suites that
//! run it: a display's blanks, a compositor's commits and flips, and the
//! harness's marks, each a line in the order of its time, under the header
//! that accounts for the events. A test describes what a compositor would
//! have shown, and judges the trace the kernel would have written of it.
//!
//! A scene's blanks begin at [`ORIGIN_US`] with sequence [`FIRST`], one
//! every [`PERIOD_US`]; [`Scene::animation`] lays out the usual run: the
//! start, two quiet blanks, the trigger, a frame at each blank the script
//! says, and the stop after an idle stretch.

/// When the first blank is, in microseconds of the monotonic clock.
pub const ORIGIN_US: i64 = 80_000_000;

/// The sequence of the first blank.
pub const FIRST: u32 = 4_000;

/// A 60 Hz refresh, in microseconds: 16.667 ms, as a mode of 60 Hz names
/// it to the microsecond (vkms's own blanks keep 16,665,600 ns,
/// measurement 0160).
pub const PERIOD_US: i64 = 16_667;

/// How long after its blank an animation's trigger is marked, in
/// microseconds.
const TRIGGER_LATE_US: i64 = 100;

/// The primary plane's address.
pub const PRIMARY: u64 = 0xffff_8be1_c0f2_4028;

/// The cursor plane's address.
pub const CURSOR: u64 = 0xffff_8be1_c0f2_5028;

/// The compositor's KMS thread.
const KMS: (&str, u32) = ("atomos-kms", 377);

/// A scene, line by line.
#[derive(Debug, Clone, Default)]
pub struct Scene {
    lines: Vec<(i64, usize, String)>,
    account: Option<(u64, u64)>,
    framebuffer: u64,
}

impl Scene {
    /// An empty scene.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The time of the blank `index` blanks after the first, in
    /// microseconds.
    #[must_use]
    pub fn blank_us(index: u32) -> i64 {
        ORIGIN_US + i64::from(index) * PERIOD_US
    }

    /// A line of `task` and `pid` at `time_us`.
    fn line(&mut self, (task, pid): (&str, u32), time_us: i64, event: &str, text: &str) {
        let line = format!(
            "{task:>16}-{pid:<7} [001] ..... {:>5}.{:06}: {event}: {text}",
            time_us / 1_000_000,
            time_us % 1_000_000
        );
        let order = self.lines.len();
        self.lines.push((time_us, order, line));
    }

    /// A mark of the harness's, or any line written to `trace_marker`.
    pub fn mark(&mut self, time_us: i64, text: &str) -> &mut Self {
        self.line(("frametrace", 412), time_us, "tracing_mark_write", text);
        self
    }

    /// The blank `index` blanks after the first, its handler `late_us`
    /// after it, on CRTC `crtc`.
    pub fn blank_on(&mut self, crtc: u32, index: u32, late_us: i64) -> &mut Self {
        let time_us = Self::blank_us(index);
        self.line(
            ("<idle>", 0),
            time_us + late_us,
            "drm_vblank_event",
            &format!(
                "crtc={crtc}, seq={}, time={}, high-prec=false",
                FIRST + index,
                time_us * 1000
            ),
        );
        self
    }

    /// The blank `index` blanks after the first, on CRTC 0.
    pub fn blank(&mut self, index: u32, late_us: i64) -> &mut Self {
        self.blank_on(0, index, late_us)
    }

    /// The blank `index` blanks after the first, on CRTC 0, `shift_us` off
    /// its time: a display whose timing changed.
    pub fn blank_shifted(&mut self, index: u32, shift_us: i64) -> &mut Self {
        let time_us = Self::blank_us(index) + shift_us;
        self.line(
            ("<idle>", 0),
            time_us + 30,
            "drm_vblank_event",
            &format!(
                "crtc=0, seq={}, time={}, high-prec=false",
                FIRST + index,
                time_us * 1000
            ),
        );
        self
    }

    /// An atomic commit at `time_us` with `flags`, setting `sets` and
    /// returning `result` 40 microseconds later.
    pub fn commit(
        &mut self,
        time_us: i64,
        flags: u32,
        sets: &[(u64, u64)],
        result: Option<i32>,
    ) -> &mut Self {
        self.line(
            KMS,
            time_us,
            "atomic_commit",
            &format!("(drm_mode_atomic_ioctl+0x4/0xb90 [drm]) flags={flags:#x}"),
        );
        for (offset, (plane, framebuffer)) in (1..).zip(sets) {
            self.line(
                KMS,
                time_us + offset,
                "plane_framebuffer",
                &format!(
                    "(drm_atomic_set_fb_for_plane+0x4/0x90 [drm]) plane={plane:#x} framebuffer={framebuffer:#x}"
                ),
            );
        }
        if let Some(result) = result {
            self.line(
                KMS,
                time_us + 40,
                "atomic_committed",
                &format!(
                    "(drm_ioctl_kernel+0xb1/0x110 [drm] <- drm_mode_atomic_ioctl) result={result}"
                ),
            );
        }
        self
    }

    /// A new frame on the primary plane, committed at `time_us`.
    pub fn frame(&mut self, time_us: i64) -> &mut Self {
        self.framebuffer = 0x1000 + (self.framebuffer + 1) % 3;
        let framebuffer = 0xffff_8be1_c3a1_0000 + self.framebuffer;
        self.commit(
            time_us,
            0x201,
            &[(PRIMARY, framebuffer), (CURSOR, 0xc0)],
            Some(0),
        )
    }

    /// The flip at the blank `index` blanks after the first, delivered
    /// `late_us` after it, on CRTC `crtc`.
    pub fn flip_on(&mut self, crtc: u32, index: u32, late_us: i64) -> &mut Self {
        self.line(
            ("<idle>", 0),
            Self::blank_us(index) + late_us,
            "drm_vblank_event_delivered",
            &format!("file=000000006a2c3f5e, crtc={crtc}, seq={}", FIRST + index),
        );
        self
    }

    /// The flip at the blank `index` blanks after the first, on CRTC 0.
    pub fn flip(&mut self, index: u32, late_us: i64) -> &mut Self {
        self.flip_on(0, index, late_us)
    }

    /// The header's account: `kept` of `written` events.
    pub fn account(&mut self, kept: u64, written: u64) -> &mut Self {
        self.account = Some((kept, written));
        self
    }

    /// How long an animation of `frames` blanks takes, as
    /// [`Scene::animation`] lays it out, in nanoseconds: from its trigger
    /// to the blank of its last frame.
    #[must_use]
    pub fn duration_ns(frames: usize) -> i64 {
        i64::try_from(frames)
            .unwrap_or(i64::MAX)
            .saturating_mul(PERIOD_US * 1000)
            - TRIGGER_LATE_US * 1000
    }

    /// The usual run of an animation: the start, the trigger after two
    /// quiet blanks, a frame committed `slack_us` before each blank
    /// `frames` says (from the third), every blank's handler `late_us`
    /// after it, ten quiet blanks and the stop.
    #[must_use]
    pub fn animation(frames: &[bool], slack_us: i64, late_us: i64) -> Self {
        Self::laid_out(frames, slack_us, late_us, 0)
    }

    /// [`Scene::animation`] from an idle display, as the test laptop's
    /// traces held most passages (roadmap M22.614): no blank is traced
    /// before the first new frame's, the vertical blank interrupt not
    /// running at rest.
    #[must_use]
    pub fn animation_from_idle(frames: &[bool], slack_us: i64, late_us: i64) -> Self {
        let first = frames.iter().position(|shown| *shown).unwrap_or(0);
        Self::laid_out(
            frames,
            slack_us,
            late_us,
            3 + u32::try_from(first).unwrap_or(u32::MAX),
        )
    }

    /// The run [`Scene::animation`] lays out, its blanks traced from the
    /// blank `traced_from` blanks after the first.
    fn laid_out(frames: &[bool], slack_us: i64, late_us: i64, traced_from: u32) -> Self {
        let mut scene = Self::new();
        let count = u32::try_from(frames.len()).unwrap_or(u32::MAX);
        scene.mark(Self::blank_us(0) - 500, "frametrace start");
        scene.mark(
            Self::blank_us(2) + TRIGGER_LATE_US,
            "frametrace trigger workspace-switch",
        );
        for index in traced_from..count + 13 {
            scene.blank(index, late_us);
        }
        for (index, shown) in (3..).zip(frames) {
            if *shown {
                scene.frame(Self::blank_us(index) - slack_us);
                scene.flip(index, late_us + 10);
            }
        }
        scene.mark(Self::blank_us(count + 13), "frametrace stop");
        scene
    }

    /// The trace's text.
    #[must_use]
    pub fn text(&self) -> String {
        let mut lines = self.lines.clone();
        lines.sort_unstable_by_key(|(time, order, _)| (*time, *order));
        let events = u64::try_from(lines.len()).unwrap_or(u64::MAX);
        let (kept, written) = self.account.unwrap_or((events, events));
        let mut text = format!(
            "# tracer: nop\n#\n# entries-in-buffer/entries-written: {kept}/{written}   #P:4\n#\n\
             #           TASK-PID     CPU#  |||||  TIMESTAMP  FUNCTION\n\
             #              | |         |   |||||     |         |\n"
        );
        for (_, _, line) in lines {
            text.push_str(&line);
            text.push('\n');
        }
        text
    }
}
