// SPDX-License-Identifier: Apache-2.0

//! A Vulkan client presenting in FIFO mode, as Mesa's WSI drives one
//! (rules R22.62): `vkcube`, on the desktop machine's software Vulkan
//! (lavapipe), presents a fixed number of frames in FIFO mode -- once on
//! the screen, once with its window on a workspace not shown -- and ends
//! both times. Three oracles:
//!
//! - **Its own requests.** Run with `WAYLAND_DEBUG=client`, the cube says
//!   every request its WSI sends: in FIFO mode, Mesa 25 waits for a
//!   barrier at each present where the compositor serves fifo-v1, and
//!   for a frame callback where it does not.
//! - **Its end.** A client waiting for frame callbacks while nobody sees
//!   its window waits for good -- a frame answers only the callbacks of a
//!   surface seen (R22.29) -- and the cube's unit is stopped at its bound;
//!   waiting for barriers, which no barrier left standing holds while
//!   nobody sees it, it presents to its count and ends.
//! - **Its own times.** Covered, only the target time each present asks
//!   for (commit-timing-v1) holds its update back, and the compositor is
//!   to apply each at its time: not earlier, which would let the cube run
//!   ahead of its times, and not later, which would make it wait longer
//!   than it asked. The cube's log says both sides: the time each present
//!   asked for (`set_timestamp`, on `CLOCK_MONOTONIC`), and when the cube
//!   read that its update was applied unseen -- its feedback told
//!   `discarded` --, by libwayland's stamp on the wall clock. That stamp
//!   is not the release itself: libwayland prints an event as the client
//!   dispatches it from its queue, so it lies after the release by however
//!   long Mesa took to come to its queue, drawing a frame meanwhile; two
//!   events sent apart are read in one dispatch, stamped microseconds
//!   apart. It is an upper proxy of the release. Each covered update's
//!   release, counted from its target, lies at most [`LEAD`] refreshes
//!   before and [`LAG`] refreshes after the run's median, so that the two
//!   clocks' offset, which the guest does not say, cancels.
//!
//! **What the cube asks for while covered** (coveredpace, measured
//! 2026-12-31). Mesa's WSI aims each present a refresh after the one
//! before, on the grid of the last presentation it was told, and jumps as
//! many whole refreshes further as that presentation came after its
//! target, until the present that jumped is done with
//! (`display_time_error` and `display_time_correction`, `set_timestamp`
//! and `next_phase_locked_time` in `src/vulkan/wsi/wsi_common_wayland.c`,
//! read in Mesa 26.3.3; every target the image's Mesa 25.0.7 asked for in
//! the measured run lies where they put it). Only `presented` renews that
//! lateness, and every update of a window no frame places is `discarded`:
//! the lateness of the cube's last frame shown before it was covered sets
//! its pace for as long as it stays covered. On the desktop machine's
//! software rasteriser a frame takes several refreshes; a run whose last
//! timed frame came 222 ms late presented one frame in nine refreshes
//! covered, every update applied at its time -- one present a refresh, the
//! next 17 refreshes on. So each covered present is asked for at least one
//! refresh and at most `E / refresh + 1` refreshes (whole refreshes) after
//! the one before, E that lateness ([`Paced`]).
//!
//! **That bound has no ceiling.** It is read from the run itself, and E is
//! however late the software rasteriser showed the cube's last frame
//! before the workspace changed: 0 ms, 236 ms and 285 ms in the three runs
//! of 2027-01-01, about 760 ms in the finding's run of 392 ms a frame,
//! each passing. So a slow pace is not red here where Mesa asked for it:
//! the pace of a hidden window under Mesa's own lateness is accepted as
//! the product's, and what holds the compositor is that each update is
//! applied at its time (the coordinator's word of 2027-01-01 on
//! coveredpace; presentation-time's `presented` is never told of an update
//! no frame showed to make Mesa renew E, and Mesa is not patched, decision
//! 0300). The test says how many presents it read covered and how many
//! refreshes apart their targets lay on average -- the covered pace, from
//! the cube's own times -- and the frames of the whole run and the time it
//! took, its start and its frames shown included, so that a later run can
//! be compared.
//!
//! The other workspace is shown by Super+Page Down, GNOME's key, once the
//! cube's window is on the screen, and the cube is read still running
//! after the screen shows the empty workspace, which it shows still.
//!
//! Which of the session's ways lets a covered client go on is not told
//! apart here: its barrier ignored, the frames its target times ask for,
//! or the frames its own commits ask for each keep it going alone, as
//! breakers showed (2026-12-25). The first is held by the compositor's
//! session test of a covered client.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::process::Stdio;
use std::time::Instant;

use atomos_palette::BACKGROUND;
use atomos_testkit::qemu::{Machine, PoweredOn};
use atomos_testkit::timeout::Timeout;

use super::app_start::{WRAP, ids, line_parsed};
use super::desktop::{
    BAR_HEIGHT, DesktopMachine, a_desktop_built_with, a_desktop_started, as_ada, below_the_bar,
    first_screen_that, until_logged_in,
};
use super::login::ssh_as;

/// The frames the cube presents on the screen: a few seconds' worth where
/// the software rasteriser draws the screen several times a second.
const FRAMES: u32 = 60;

/// The frames it presents to be covered: within [`Timeout::Boot`] at the
/// slowest pace a covered cube was seen to ask for -- 392 ms a frame on a
/// busy build VM (finding qa-20261231-coveredpace), what Mesa's correction
/// asks where the last frame shown came about 760 ms late --, and at one a
/// refresh, 5 s, past the second or two the steps that cover it take.
const COVERED_FRAMES: u32 = 400;

/// How many refreshes before the covered run's median an update may be
/// applied: it is applied as the frame presented at or after its target is
/// dispatched, at most three refreshes before that frame's presentation --
/// the frame clock's longest estimate of an update (`atomos-compositor`'s
/// `frame_clock`) --, and one more for where the median itself lies.
const LEAD: i64 = 4;

/// How many refreshes after the covered run's median an update may be
/// read applied: the compositor's one thread may be drawing a frame as
/// its time comes -- the desktop machine's software rasteriser took up to
/// 74 ms for one, five and a half refreshes at 75 Hz --, and the stamp it
/// is read by is the cube's own dispatch of the event, after the release
/// by as long as the cube's WSI took to come to its queue, a frame of its
/// own drawn meanwhile: as much again. The latest of three runs' covered
/// updates was read 80 ms, six refreshes, after the median (coveredpace,
/// 2026-12-31 and 2027-01-01); a deadline never armed read updates up to
/// 9.8 refreshes before it, and releases that do not wait for their times
/// a minute apart.
const LAG: i64 = 12;

/// What Mesa's WSI takes off the target it sends, in nanoseconds: it keeps
/// the blank it aims at as the present's target and asks for 500
/// microseconds before it, against rounding (`set_timestamp` in
/// `src/vulkan/wsi/wsi_common_wayland.c`).
const MESA_MARGIN_NS: i64 = 500_000;

/// Nanoseconds in a second.
const NANOSECONDS: i64 = 1_000_000_000;

/// The cube's unit in `ada`'s service manager.
const CUBE: &str = "atomos-test-cube";

/// The share of the screen below the top bar in the desktop's background
/// where no window is shown: the empty desktop's, as
/// [`every_app_stopped`](super::desktop::every_app_stopped) holds it.
const EMPTY: f64 = 0.99;

/// The packages the machine carries beside the desktop's: `socat`, as
/// every desktop machine of the tests, and the cube with the software
/// Vulkan it draws on (lavapipe) -- a machine whose configuration names no
/// graphics category carries neither.
const PACKAGES: [&str; 3] = ["socat", "vulkan-tools", "mesa-vulkan-drivers"];

/// The desktop machine of [`super::desktop::a_desktop_machine`], built in
/// `at` with [`PACKAGES`], and powered on: its session, `ada` logging in
/// by the key it was built with, handed out once its claims are told
/// ([`PoweredOn::session`]).
pub(crate) fn a_desktop_machine_with_the_cube(at: &Path) -> PoweredOn<DesktopMachine> {
    let key = a_desktop_built_with(at, &PACKAGES);
    a_desktop_started(at, at, &key, super::desktop::PROCESSORS)
}

/// What the cube's run says, read from the script's lines `<name>=<value>`.
#[derive(Debug, PartialEq, Eq)]
struct Ran {
    /// The unit's exit status, as `systemd-run --wait` returns it.
    status: u32,
    /// The barriers it waited for: `wp_fifo_v1.wait_barrier` requests.
    barriers: u32,
    /// How long it ran, in milliseconds, as the machine's clock says.
    took_ms: u32,
}

/// The number `name` has in `said`'s lines `<name>=<value>`.
fn said_number(said: &str, name: &str) -> u32 {
    said.lines()
        .find_map(|line| line.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no {name} in:\n{said}"))
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("{name} is no number in:\n{said}"))
}

/// The script that runs the cube in `ada`'s service manager, as her apps
/// are, in FIFO mode (`--present_mode 2`) for `frames` frames and `bound`
/// at the most, its requests written to a file and counted, and says how
/// it ended and how long it took, and then the lines of the cube's log
/// that tell its presents' times ([`presents`]).
fn script(frames: u32, bound: Timeout) -> String {
    let bound = bound.duration().as_secs();
    format!(
        "log=\"$XDG_RUNTIME_DIR/{CUBE}.log\"; begun=$(date +%s%N); \
         systemd-run --user --wait --collect --unit={CUBE} -p RuntimeMaxSec={bound} \
         -p StandardOutput=truncate:\"$log\" -p StandardError=append:\"$log\" \
         -E WAYLAND_DEBUG=client \
         vkcube --wsi wayland --present_mode 2 --c {frames} 2>&1; \
         status=$?; ended=$(date +%s%N); \
         echo status=$status; \
         echo took_ms=$(( (ended - begun) / 1000000 )); \
         echo barriers=$(grep -c 'wp_fifo_v1#[0-9]*\\.wait_barrier()' \"$log\"); \
         echo callbacks=$(grep -c 'wl_surface#[0-9]*\\.frame(' \"$log\"); \
         echo timestamps=$(grep -c 'wp_commit_timer_v1#[0-9]*\\.set_timestamp(' \"$log\"); \
         grep -E '\\.set_timestamp\\(|wp_presentation#[0-9]+\\.feedback\\(|wp_presentation_feedback#[0-9]+\\.(presented|discarded)\\(' \"$log\"; \
         true"
    )
}

/// Says how long after the covered cube's start the test reached `what`,
/// so that a failed run shows which step took its time.
fn step_timed(what: &str, started: Instant) {
    println!(
        "{what}: {:.1} s after the cube started",
        started.elapsed().as_secs_f64()
    );
}

/// What the cube's run said, printed under `what` but for its log's lines.
fn cube_ran(said: &str, what: &str) -> Ran {
    let own: Vec<&str> = said
        .lines()
        .filter(|line| line_parsed(line).is_none())
        .collect();
    println!("{what}:\n{}", own.join("\n"));
    Ran {
        status: said_number(said, "status"),
        barriers: said_number(said, "barriers"),
        took_ms: said_number(said, "took_ms"),
    }
}

/// How one present of the cube ended, as its presentation feedback was
/// told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FeedbackEnd {
    /// Nothing yet: the cube ended first.
    Waiting,
    /// Shown at `at_ns`, on `CLOCK_MONOTONIC`, the screen refreshing every
    /// `refresh_ns`, told by the log's message `read`.
    Presented {
        /// When it was shown, in nanoseconds.
        at_ns: i64,
        /// The screen's refresh, in nanoseconds.
        refresh_ns: i64,
        /// The place of the message that told it among the log's.
        read: usize,
    },
    /// Never shown, told so at libwayland's stamp `stamp_us`: the wall
    /// clock in microseconds, modulo [`WRAP`], as the cube dispatched the
    /// event from its queue -- after the compositor sent it, by however
    /// long the cube took to come to its queue.
    Discarded {
        /// When the cube dispatched it, in microseconds modulo 2^32.
        stamp_us: i64,
    },
}

/// One present of the cube, as its log says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Present {
    /// The place among the log's messages of the request that asked for
    /// its feedback.
    asked: usize,
    /// The time its WSI meant it for, in nanoseconds of `CLOCK_MONOTONIC`:
    /// the time it sent, and the margin it took off ([`MESA_MARGIN_NS`]);
    /// none for a present it did not time.
    target_ns: Option<i64>,
    /// How it ended.
    told: FeedbackEnd,
}

/// The cube's presents, in order, read from libwayland's log of its
/// messages: each `wp_presentation.feedback` it asked for, the time its
/// `wp_commit_timer_v1.set_timestamp` named in the same present -- sent
/// before the feedback is asked for --, and the event that ended the
/// feedback. A feedback's id is given again once its event came, and is
/// then the new one's.
fn presents(log: &str) -> Vec<Present> {
    let mut presents: Vec<Present> = Vec::new();
    let mut open: HashMap<&str, usize> = HashMap::new();
    let mut target_ns = None;
    for (place, line) in log.lines().filter_map(line_parsed).enumerate() {
        match (line.request, line.interface, line.message) {
            (true, "wp_commit_timer_v1", "set_timestamp") => {
                target_ns =
                    timestamp(line.arguments).and_then(|sent| sent.checked_add(MESA_MARGIN_NS));
            }
            (true, "wp_presentation", "feedback") => {
                if let Some(id) = ids(line.arguments).last() {
                    open.insert(id, presents.len());
                    presents.push(Present {
                        asked: place,
                        target_ns: target_ns.take(),
                        told: FeedbackEnd::Waiting,
                    });
                }
            }
            (false, "wp_presentation_feedback", "presented") => {
                let index = open.remove(line.object);
                if let (Some(index), Some((at_ns, refresh_ns))) =
                    (index, presentation(line.arguments))
                {
                    presents[index].told = FeedbackEnd::Presented {
                        at_ns,
                        refresh_ns,
                        read: place,
                    };
                }
            }
            (false, "wp_presentation_feedback", "discarded") => {
                if let Some(index) = open.remove(line.object) {
                    presents[index].told = FeedbackEnd::Discarded {
                        stamp_us: line.stamp,
                    };
                }
            }
            _ => {}
        }
    }
    presents
}

/// The numbers of a message's `arguments`, each one unsigned and decimal,
/// or none where one is not.
fn numbers(arguments: &str) -> Option<Vec<i64>> {
    arguments
        .split(',')
        .map(|argument| {
            let argument = argument.trim();
            argument
                .bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| argument.parse().ok())
                .flatten()
        })
        .collect()
}

/// A time the protocols name by its seconds' high and low halves and its
/// nanoseconds, the first three of `arguments`, in nanoseconds.
fn split_time_ns(arguments: &[i64]) -> Option<i64> {
    let &[high, low, subsecond, ..] = arguments else {
        return None;
    };
    let seconds = high.checked_mul(1 << 32)?.checked_add(low)?;
    seconds.checked_mul(NANOSECONDS)?.checked_add(subsecond)
}

/// The time `wp_commit_timer_v1.set_timestamp(tv_sec_hi, tv_sec_lo,
/// tv_nsec)` names, in nanoseconds.
fn timestamp(arguments: &str) -> Option<i64> {
    split_time_ns(&numbers(arguments)?)
}

/// When `wp_presentation_feedback.presented(tv_sec_hi, tv_sec_lo, tv_nsec,
/// refresh, ...)` says the update was shown, and the refresh it names, in
/// nanoseconds.
fn presentation(arguments: &str) -> Option<(i64, i64)> {
    let numbers = numbers(arguments)?;
    Some((split_time_ns(&numbers)?, *numbers.get(3)?))
}

/// What the cube's presents say of its pace while covered: every present
/// asked for after it was told of its last frame shown, timed and told
/// `discarded` -- not the presents on the screen that covering it
/// discarded.
#[derive(Debug, PartialEq, Eq)]
struct Paced {
    /// The screen's refresh as the last frame shown told it, in
    /// nanoseconds.
    refresh_ns: i64,
    /// How late that frame was shown after its target, in nanoseconds: the
    /// lateness Mesa's WSI corrects its later targets by, and which no
    /// `discarded` renews; nought where it was shown in time or untimed.
    late_ns: i64,
    /// For each covered present but the first, the refreshes its target
    /// lies after the one before, rounded to the nearest.
    steps: Vec<i64>,
    /// For each covered present, how long after its target its update was
    /// applied, less the median of them all, in nanoseconds: the wall
    /// clock's and `CLOCK_MONOTONIC`'s offset cancelled.
    released_ns: Vec<i64>,
}

impl Paced {
    /// The most refreshes a covered present may be asked for after the one
    /// before: Mesa's WSI aims a refresh on and jumps the lateness's whole
    /// refreshes further.
    const fn most_steps(&self) -> i64 {
        self.late_ns / self.refresh_ns + 1
    }

    /// How many refreshes apart the covered presents' targets lay on
    /// average, in tenths of a refresh, rounded down: the covered pace,
    /// read from the cube's own times, free of its start and of the frames
    /// it showed. None with no two covered presents to count between.
    fn tenths_a_present(&self) -> Option<i64> {
        let count = i64::try_from(self.steps.len())
            .ok()
            .filter(|&count| count > 0)?;
        Some(self.steps.iter().sum::<i64>() * 10 / count)
    }
}

/// The pace of `presents` while covered, where a frame of them was shown,
/// with a refresh, and timed presents asked for after the cube was told so
/// were told `discarded`.
fn paced(presents: &[Present]) -> Option<Paced> {
    let (shown, at_ns, refresh_ns, read) = presents
        .iter()
        .filter_map(|present| match present.told {
            FeedbackEnd::Presented {
                at_ns,
                refresh_ns,
                read,
            } => Some((present, at_ns, refresh_ns, read)),
            FeedbackEnd::Waiting | FeedbackEnd::Discarded { .. } => None,
        })
        .max_by_key(|(_, _, _, read)| *read)?;
    if refresh_ns <= 0 {
        return None;
    }
    let late_ns = shown
        .target_ns
        .map_or(0, |target_ns| at_ns.saturating_sub(target_ns).max(0));
    let covered: Vec<(i64, i64)> = presents
        .iter()
        .filter(|present| present.asked > read)
        .filter_map(|present| match (present.target_ns, present.told) {
            (Some(target_ns), FeedbackEnd::Discarded { stamp_us }) => Some((target_ns, stamp_us)),
            _ => None,
        })
        .collect();
    let &(first_target_ns, first_stamp_us) = covered.first()?;
    let steps = covered
        .windows(2)
        .map(|pair| (pair[1].0 - pair[0].0 + refresh_ns / 2).div_euclid(refresh_ns))
        .collect();
    let waited: Vec<i64> = covered
        .iter()
        .map(|&(target_ns, stamp_us)| {
            (stamp_us - first_stamp_us).rem_euclid(WRAP) * 1000 - (target_ns - first_target_ns)
        })
        .collect();
    let mut sorted = waited.clone();
    sorted.sort_unstable();
    let median = sorted[sorted.len() / 2];
    Some(Paced {
        refresh_ns,
        late_ns,
        steps,
        released_ns: waited.iter().map(|waited| waited - median).collect(),
    })
}

/// The cube presents its frames on the screen of `machine`'s session,
/// reached through `port` with `ada`'s `key`, waiting for fifo-v1's
/// barrier at each, and again, to its end, with its window on a workspace
/// not shown, each covered update applied at the time it asked for.
pub(crate) fn a_cube_in_fifo_mode_runs_to_its_end_shown_and_covered(
    machine: &Machine,
    port: u16,
    key: &Path,
) {
    // No app runs at login (R22.63): the cube's window is the one there.
    until_logged_in(machine, port, key);
    let shown = cube_ran(
        &as_ada(
            port,
            key,
            &script(FRAMES, Timeout::Start),
            "the cube on the screen",
        ),
        "the cube on the screen",
    );
    assert_eq!(shown.status, 0, "the cube ended on the screen");
    assert!(
        shown.barriers >= FRAMES,
        "each present waited for a barrier: {} for {FRAMES} frames",
        shown.barriers
    );
    // Again, and once its window is drawn, the next workspace shown. The
    // first cube's window gone first, so that the window drawn next is the
    // second's: one still closing had the next workspace shown before the
    // second cube's window opened -- there, shown (2026-12-25).
    first_screen_that(machine, "the first cube's window gone", |picture| {
        below_the_bar(picture, BAR_HEIGHT).share_of(BACKGROUND, 2) > EMPTY
    });
    let running = ssh_as("ada", port, key, &script(COVERED_FRAMES, Timeout::Boot))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("ssh runs; the effect stage checks that it is installed");
    let started = Instant::now();
    first_screen_that(machine, "the cube's window drawn", |picture| {
        below_the_bar(picture, BAR_HEIGHT).share_of(BACKGROUND, 2) < EMPTY
    });
    step_timed("the cube's window drawn", started);
    machine
        .press_together(&["meta_l", "pgdn"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    first_screen_that(machine, "the empty workspace shown", |picture| {
        below_the_bar(picture, BAR_HEIGHT).share_of(BACKGROUND, 2) > EMPTY
    });
    step_timed("the empty workspace shown", started);
    let state = as_ada(
        port,
        key,
        &format!("systemctl --user is-active {CUBE}; true"),
        "the cube's state read",
    );
    step_timed("the cube's state read", started);
    assert_eq!(state.trim(), "active", "the cube runs on while covered");
    // Its window stayed on the workspace left: the screen is empty still.
    let still = machine
        .screen()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        below_the_bar(&still, BAR_HEIGHT).share_of(BACKGROUND, 2) > EMPTY,
        "the cube's window stays on the workspace not shown; the screen is mostly {:?}",
        still.commonest()
    );
    let out = running
        .wait_with_output()
        .expect("the login that runs the cube ends");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    ended_covered_in_time(&cube_ran(&said, "the cube on a workspace not shown"), &said);
}

/// The covered cube, whose run said `said`, ended and waited for a barrier
/// at each present -- held first, so that a cube that did not end is said
/// to be so, not read for a pace it never had --, and then its updates
/// were applied at the times it asked for ([`held_to_its_times`]).
fn ended_covered_in_time(covered: &Ran, said: &str) {
    assert_eq!(covered.status, 0, "the cube ended while covered");
    assert!(
        covered.barriers >= COVERED_FRAMES,
        "each present while covered waited for a barrier: {} for {COVERED_FRAMES} frames",
        covered.barriers
    );
    let paced = paced(&presents(said)).unwrap_or_else(|| {
        panic!("the cube's log names no frame shown and then timed presents discarded:\n{said}")
    });
    held_to_its_times(&paced, covered.took_ms);
}

/// The covered cube's updates were applied at the times it asked for, and
/// it asked for each as Mesa's WSI aims it ([`Paced`]): said -- how many
/// presents were read covered and how many refreshes apart their targets
/// lay on average ([`Paced::tenths_a_present`]), with the whole run's
/// [`COVERED_FRAMES`] frames and its `took_ms` milliseconds, its start and
/// its frames shown included --, then held for each present, every one out
/// of bounds named.
fn held_to_its_times(paced: &Paced, took_ms: u32) {
    let Paced {
        refresh_ns,
        late_ns,
        steps,
        released_ns,
    } = paced;
    let refresh_us = refresh_ns / 1000;
    let mut asked: BTreeMap<i64, usize> = BTreeMap::new();
    for step in steps {
        *asked.entry(*step).or_default() += 1;
    }
    let earliest = released_ns.iter().min().copied().unwrap_or_default() / 1000;
    let latest = released_ns.iter().max().copied().unwrap_or_default() / 1000;
    let tenths = paced.tenths_a_present().unwrap_or_default();
    println!(
        "covered: {} presents, their targets {}.{} refreshes apart on average; the whole run \
         {COVERED_FRAMES} frames in {took_ms} ms, its start and its frames shown included",
        released_ns.len(),
        tenths / 10,
        tenths % 10
    );
    println!(
        "covered: {} presents, the screen refreshing every {refresh_us} microseconds; the last \
         frame shown came {} microseconds after its target; refreshes asked after the present \
         before, and how many presents asked so many: {asked:?}; each update read applied \
         from {earliest} to {latest} microseconds of the median",
        released_ns.len(),
        late_ns / 1000,
    );
    assert!(
        released_ns.len() >= usize::try_from(COVERED_FRAMES / 2).unwrap_or(usize::MAX),
        "the cube presented covered for most of its frames: {} of {COVERED_FRAMES}",
        released_ns.len()
    );
    let most = paced.most_steps();
    let out_of_steps: Vec<(usize, i64)> = steps
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, step)| !(1..=most).contains(step))
        .collect();
    assert!(
        out_of_steps.is_empty(),
        "each covered present is asked for 1 to {most} refreshes after the one before; \
         (present, refreshes) out of it: {out_of_steps:?}"
    );
    let (lead_ns, lag_ns) = (LEAD * refresh_ns, LAG * refresh_ns);
    let untimely: Vec<(usize, i64)> = released_ns
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, released)| !(-lead_ns..=lag_ns).contains(released))
        .map(|(index, released)| (index, released / 1000))
        .collect();
    assert!(
        untimely.is_empty(),
        "each covered update is applied from {LEAD} refreshes before to {LAG} after its time, \
         of the median; (present, microseconds) out of it: {untimely:?}"
    );
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        COVERED_FRAMES, FeedbackEnd, Paced, Present, Ran, WRAP, cube_ran, ended_covered_in_time,
        held_to_its_times, paced, presents,
    };

    /// The lines of the covered cube's log the script returns, as
    /// libwayland 1.23 printed them in the measured run of 2026-12-31
    /// (coveredpace), from its first present on: three untimed presents
    /// and four timed ones shown or waiting on the screen, the workspace
    /// left -- the last shown, those behind it discarded -- and five
    /// presents covered, the feedback's ids given again.
    const MEASURED: &str = "\
[1674380.889] {mesa vk surface 3 swapchain 0 queue}  -> wp_presentation#14.feedback(wl_surface#3, new id wp_presentation_feedback#31)
[1674386.692] {mesa vk surface 3 swapchain 0 queue}  -> wp_presentation#14.feedback(wl_surface#3, new id wp_presentation_feedback#29)
[1674388.048] {mesa vk surface 3 swapchain 0 queue}  -> wp_presentation#14.feedback(wl_surface#3, new id wp_presentation_feedback#27)
[1674492.793] {mesa vk surface 3 swapchain 0 queue} wp_presentation_feedback#31.presented(0, 40, 495822000, 13334000, 0, 0, 7)
[1674492.824] {mesa vk display queue}  -> wp_commit_timer_v1#26.set_timestamp(0, 40, 508656000)
[1674492.846] {mesa vk surface 3 swapchain 0 queue}  -> wp_presentation#14.feedback(wl_surface#3, new id wp_presentation_feedback#31)
[1674566.831] {mesa vk display queue}  -> wp_commit_timer_v1#26.set_timestamp(0, 40, 521990000)
[1674566.835] {mesa vk surface 3 swapchain 0 queue}  -> wp_presentation#14.feedback(wl_surface#3, new id wp_presentation_feedback#35)
[1674638.186] {mesa vk surface 3 swapchain 0 queue} wp_presentation_feedback#29.presented(0, 40, 583662000, 13334000, 0, 0, 7)
[1674639.348] {mesa vk display queue}  -> wp_commit_timer_v1#26.set_timestamp(0, 40, 596496000)
[1674639.352] {mesa vk surface 3 swapchain 0 queue}  -> wp_presentation#14.feedback(wl_surface#3, new id wp_presentation_feedback#29)
[1674713.272] {mesa vk surface 3 swapchain 0 queue} wp_presentation_feedback#27.presented(0, 40, 656443000, 13334000, 0, 0, 7)
[1674714.601] {mesa vk display queue}  -> wp_commit_timer_v1#26.set_timestamp(0, 40, 669277000)
[1674714.606] {mesa vk surface 3 swapchain 0 queue}  -> wp_presentation#14.feedback(wl_surface#3, new id wp_presentation_feedback#27)
[1674751.992] {mesa vk surface 3 swapchain 0 queue} wp_presentation_feedback#31.presented(0, 40, 730801000, 13334000, 0, 0, 7)
[1674751.999] {mesa vk surface 3 swapchain 0 queue} wp_presentation_feedback#35.discarded()
[1674752.002] {mesa vk surface 3 swapchain 0 queue} wp_presentation_feedback#29.discarded()
[1674752.021] {mesa vk surface 3 swapchain 0 queue} wp_presentation_feedback#27.discarded()
[1674763.771] {mesa vk display queue}  -> wp_commit_timer_v1#26.set_timestamp(0, 40, 890309000)
[1674763.774] {mesa vk surface 3 swapchain 0 queue}  -> wp_presentation#14.feedback(wl_surface#3, new id wp_presentation_feedback#27)
[1674768.615] {mesa vk display queue}  -> wp_commit_timer_v1#26.set_timestamp(0, 40, 903643000)
[1674768.618] {mesa vk surface 3 swapchain 0 queue}  -> wp_presentation#14.feedback(wl_surface#3, new id wp_presentation_feedback#29)
[1674860.412] {mesa vk surface 3 swapchain 0 queue} wp_presentation_feedback#27.discarded()
[1674860.418] {mesa vk surface 3 swapchain 0 queue} wp_presentation_feedback#29.discarded()
[1674861.822] {mesa vk display queue}  -> wp_commit_timer_v1#26.set_timestamp(0, 41, 130321000)
[1674861.826] {mesa vk surface 3 swapchain 0 queue}  -> wp_presentation#14.feedback(wl_surface#3, new id wp_presentation_feedback#29)
[1674862.858] {mesa vk display queue}  -> wp_commit_timer_v1#26.set_timestamp(0, 41, 143655000)
[1674862.862] {mesa vk surface 3 swapchain 0 queue}  -> wp_presentation#14.feedback(wl_surface#3, new id wp_presentation_feedback#27)
[1675102.755] {mesa vk surface 3 swapchain 0 queue} wp_presentation_feedback#29.discarded()
[1675103.918] {mesa vk display queue}  -> wp_commit_timer_v1#26.set_timestamp(0, 41, 370333000)
[1675103.922] {mesa vk surface 3 swapchain 0 queue}  -> wp_presentation#14.feedback(wl_surface#3, new id wp_presentation_feedback#29)
[1675115.031] {mesa vk surface 3 swapchain 0 queue} wp_presentation_feedback#27.discarded()
status=0
";

    /// A present untimed, at `asked`, told `told`.
    const fn untimed(asked: usize, told: FeedbackEnd) -> Present {
        Present {
            asked,
            target_ns: None,
            told,
        }
    }

    /// Verifies: R22.62. Technique: partition. Oracle: specification --
    /// libwayland's log of the cube's messages as it printed them: presents
    /// untimed and timed, shown, discarded and still waiting, each feedback
    /// paired with the time its present named and the margin Mesa took off
    /// it, an id given again read as the new feedback's.
    #[test]
    fn each_present_is_read_with_its_time_and_how_its_feedback_ended() {
        let read = presents(MEASURED);
        assert_eq!(read.len(), 12);
        assert_eq!(
            read[0],
            untimed(
                0,
                FeedbackEnd::Presented {
                    at_ns: 40_495_822_000,
                    refresh_ns: 13_334_000,
                    read: 3,
                }
            )
        );
        assert_eq!(
            read[3],
            Present {
                asked: 5,
                target_ns: Some(40_509_156_000),
                told: FeedbackEnd::Presented {
                    at_ns: 40_730_801_000,
                    refresh_ns: 13_334_000,
                    read: 14,
                },
            }
        );
        assert_eq!(
            read[4],
            Present {
                asked: 7,
                target_ns: Some(40_522_490_000),
                told: FeedbackEnd::Discarded {
                    stamp_us: 1_674_751_999
                },
            }
        );
        assert_eq!(
            read[9],
            Present {
                asked: 25,
                target_ns: Some(41_130_821_000),
                told: FeedbackEnd::Discarded {
                    stamp_us: 1_675_102_755
                },
            }
        );
        assert_eq!(
            read[11],
            Present {
                asked: 30,
                target_ns: Some(41_370_833_000),
                told: FeedbackEnd::Waiting,
            }
        );
        assert_eq!(
            presents(
                "[1.000]  -> wp_commit_timer_v1#2.set_timestamp(0, x, 1)\n\
                 [1.001]  -> wp_presentation#3.feedback(wl_surface#4, new id wp_presentation_feedback#5)\n\
                 [1.002] wp_presentation_feedback#5.presented(0, 1)\n\
                 [1.003] wp_presentation_feedback#9.discarded()"
            ),
            [untimed(1, FeedbackEnd::Waiting)],
            "a time that is no number, a presentation without its refresh and an \
             unknown feedback's event read as nothing"
        );
    }

    /// Verifies: R22.62. Technique: partition. Oracle: specification --
    /// Mesa's `set_timestamp` and `presentation_handle_presented`
    /// (`src/vulkan/wsi/wsi_common_wayland.c`): the lateness of the last
    /// frame shown is the time it was shown less its target, nought for
    /// one untimed or shown early; the covered presents are the timed ones
    /// asked for after it and told discarded, their steps counted in the
    /// refresh it told, their releases from the median.
    #[test]
    fn the_pace_covered_is_read_from_the_last_frame_shown_on() {
        let read = paced(&presents(MEASURED)).expect("a frame shown, then covered presents");
        assert_eq!(
            read,
            Paced {
                refresh_ns: 13_334_000,
                late_ns: 221_645_000,
                steps: vec![1, 17, 1],
                released_ns: vec![-1_273_000, -14_601_000, 1_058_000, 0],
            }
        );
        assert_eq!(read.most_steps(), 17);
        let shown = |target_ns| Present {
            asked: 0,
            target_ns,
            told: FeedbackEnd::Presented {
                at_ns: 10_000,
                refresh_ns: 100,
                read: 1,
            },
        };
        let covered = Present {
            asked: 2,
            target_ns: Some(20_000),
            told: FeedbackEnd::Discarded { stamp_us: 5 },
        };
        let late = |presents: &[Present]| paced(presents).map(|read| read.late_ns);
        assert_eq!(late(&[shown(None), covered]), Some(0), "untimed");
        assert_eq!(late(&[shown(Some(20_000)), covered]), Some(0), "early");
        assert_eq!(late(&[shown(Some(9_850)), covered]), Some(150));
        assert_eq!(
            paced(&[shown(Some(9_850)), covered]).map(|read| read.most_steps()),
            Some(2)
        );
        assert_eq!(paced(&[covered]), None, "no frame shown");
        assert_eq!(paced(&[shown(None)]), None, "nothing covered");
        assert_eq!(
            paced(&[
                shown(None),
                Present {
                    asked: 1,
                    ..covered
                }
            ]),
            None,
            "a present asked for before the last frame shown was told is no covered one"
        );
        let unrefreshed = Present {
            told: FeedbackEnd::Presented {
                at_ns: 10_000,
                refresh_ns: 0,
                read: 1,
            },
            ..shown(None)
        };
        assert_eq!(
            paced(&[unrefreshed, covered]),
            None,
            "no refresh to count in"
        );
    }

    /// Verifies: R22.62. Technique: partition. Oracle: specification --
    /// the script's own lines: the cube's status, the barriers it waited
    /// for and how long it ran, whatever libwayland's lines stand among
    /// them.
    #[test]
    fn the_cube_s_run_is_read_from_the_script_s_own_lines() {
        let said = "status=0\ntook_ms=60468\nbarriers=797\ncallbacks=0\ntimestamps=397\n\
                    [1675115.031] {mesa vk surface 3 swapchain 0 queue} \
                    wp_presentation_feedback#27.discarded()\n";
        assert_eq!(
            cube_ran(said, "the covered cube"),
            Ran {
                status: 0,
                barriers: 797,
                took_ms: 60468
            }
        );
    }

    /// Verifies: R22.62. Technique: partition. Oracle: specification -- a
    /// covered cube stopped at its bound, whose log names no present
    /// covered, is said not to have ended, before its log is read for a
    /// pace it never had.
    #[test]
    #[should_panic(expected = "the cube ended while covered")]
    fn a_covered_cube_that_did_not_end_is_said_so_before_its_pace_is_read() {
        let stopped = Ran {
            status: 1,
            barriers: 3,
            took_ms: 300_000,
        };
        ended_covered_in_time(&stopped, "status=1\ntook_ms=300000\nbarriers=3\n");
    }

    /// A covered run of [`COVERED_FRAMES`] presents one refresh apart, each
    /// read applied at the median but the last, read `last_refreshes`
    /// refreshes after it.
    fn read_late_by(last_refreshes: i64) -> Paced {
        let refresh_ns = 13_334_000;
        let count = usize::try_from(COVERED_FRAMES).expect("a count");
        let mut released_ns = vec![0; count];
        released_ns[count - 1] = last_refreshes * refresh_ns;
        Paced {
            refresh_ns,
            late_ns: 0,
            steps: vec![1; count - 1],
            released_ns,
        }
    }

    /// Verifies: R22.62. Technique: boundary. Oracle: specification -- an
    /// update read as applied up to eleven refreshes after the median -- a
    /// frame the compositor drew as its time came, and the cube's own
    /// dispatch of the event after a frame of its own -- is held in time.
    #[test]
    fn an_update_read_late_by_a_frame_drawn_and_the_cube_s_dispatch_is_in_time() {
        held_to_its_times(&read_late_by(11), 5400);
    }

    /// Verifies: R22.62. Technique: boundary. Oracle: specification -- one
    /// read past [`super::LAG`] refreshes after the median is named.
    #[test]
    #[should_panic(expected = "(399, 173342)")]
    fn an_update_read_later_than_its_lag_is_named() {
        held_to_its_times(&read_late_by(13), 5400);
    }

    /// Verifies: R22.62. Technique: partition. Oracle: specification --
    /// the covered pace is the mean of the steps between the covered
    /// presents' targets: acceptance run 1 of 2027-01-01 (195 steps of
    /// one refresh and 195 of 22) 11.5 refreshes, run 3 (391 of one) one,
    /// the measured log's [1, 17, 1] 6.3; a single covered present none.
    #[test]
    fn the_covered_pace_is_the_mean_step_between_covered_targets() {
        let with_steps = |steps: Vec<i64>| Paced {
            refresh_ns: 13_334_000,
            late_ns: 0,
            steps,
            released_ns: Vec::new(),
        };
        let run1: Vec<i64> = [1, 22].repeat(195);
        assert_eq!(
            [
                with_steps(run1).tenths_a_present(),
                with_steps(vec![1; 391]).tenths_a_present(),
                with_steps(vec![1, 17, 1]).tenths_a_present(),
                with_steps(Vec::new()).tenths_a_present(),
            ],
            [Some(115), Some(10), Some(63), None]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R22.62. Technique: partition. Oracle: specification --
        /// whatever the offset of libwayland's wall clock from
        /// `CLOCK_MONOTONIC`, and wherever its stamps wrap at 2^32
        /// microseconds, each covered update's release -- in the order the
        /// updates were committed, as a surface's queue applies them -- is
        /// read as how much later than the median it was applied after its
        /// target, and each step as the refreshes between their targets.
        #[test]
        fn a_release_is_read_free_of_the_clocks_offset(
            offset_us in 0..WRAP,
            steps in prop::collection::vec(1_i64..30, 1..40),
            delays_us in prop::collection::vec(0_i64..200_000, 40),
        ) {
            let refresh_ns = 13_334_000;
            let mut target_ns = 50 * 1_000_000_000_i64;
            let mut read = vec![Present {
                asked: 0,
                target_ns: None,
                told: FeedbackEnd::Presented { at_ns: target_ns - refresh_ns, refresh_ns, read: 1 },
            }];
            let mut applied_us = 0;
            let mut waited_us = Vec::new();
            for (index, step) in std::iter::once(0).chain(steps.iter().copied()).enumerate() {
                target_ns += step * refresh_ns;
                applied_us = (target_ns / 1000 + delays_us[index]).max(applied_us);
                waited_us.push(applied_us - target_ns / 1000);
                read.push(Present {
                    asked: index + 2,
                    target_ns: Some(target_ns),
                    told: FeedbackEnd::Discarded { stamp_us: (applied_us + offset_us).rem_euclid(WRAP) },
                });
            }
            let Paced { steps: read_steps, released_ns, .. } =
                paced(&read).expect("covered presents");
            prop_assert_eq!(read_steps, steps);
            let mut sorted = waited_us.clone();
            sorted.sort_unstable();
            let median = sorted[sorted.len() / 2];
            let expected: Vec<i64> =
                waited_us.iter().map(|waited| (waited - median) * 1000).collect();
            prop_assert_eq!(released_ns, expected);
        }
    }
}
