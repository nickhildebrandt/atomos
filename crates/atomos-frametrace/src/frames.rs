// SPDX-License-Identifier: Apache-2.0

//! One output's frames, made from a trace ([`output`]): its vertical
//! blanks, its flips, and which flips latched a new frame.
//!
//! - **A commit** is an atomic commit that neither only tested its
//!   configuration ([`TEST_ONLY`]) nor failed: the framebuffers set between
//!   its entry and its return, on the same thread, are its own. A
//!   framebuffer set outside any atomic commit is a legacy commit of its
//!   own -- a page flip, a mode set, a cursor -- committed when it is set.
//!   A commit whose return was never traced is counted
//!   ([`Output::unreturned`]): it may have failed, and the run cannot tell.
//! - **A flip** is an event delivered to a client that is no vblank wait:
//!   an event that answers a wait the same client queued on the same CRTC
//!   for that sequence or an earlier one is the wait's. A commit is the
//!   first flip's after it began: DRM takes one commit with an event per
//!   CRTC at a time, so a nonblocking commit ([`NONBLOCK`]), which returns
//!   at once, is latched by the first flip after its return, and a
//!   blocking one, which returns only after its flip's event (as modetest's
//!   atomic commits do), by the first flip after it began: the flip it
//!   waited for.
//! - **The primary plane** is the plane whose framebuffer changed most
//!   often, a change counted from a framebuffer the trace showed it before.
//!   A cursor's framebuffer stays while it moves, an overlay's while its
//!   video plays a frame; the primary plane's changes at every frame the
//!   compositor draws. Where no plane's framebuffer changed -- an idle
//!   scene whose pointer moves -- or two changed equally often, which is
//!   the primary is not known, and no flip is a new frame.
//! - **A new frame** is a flip after which the primary plane shows another
//!   framebuffer than before it, and not none.
//!
//! The trace says which plane a framebuffer went to, but not on which CRTC:
//! an output's frames are made where one CRTC flips. Where several flip,
//! [`output`] refuses the trace ([`Refused::SeveralOutputs`]); a reference
//! animation runs on one output, and the test of several (FL-1) needs the
//! CRTC in the probe (roadmap M22.31's open part).
//!
//! A CRTC's counter only counts on: its blanks and its flips come in the
//! order of their sequences, and within a recording they never span half
//! the counter's range. A trace whose blanks or flips do otherwise is
//! refused ([`Refused::Sequences`]), so that every span of blanks a
//! measure counts is short of half the counter, and counted one way.

use std::collections::BTreeMap;

use crate::trace::{Kind, NONBLOCK, TEST_ONLY, Trace};

/// A vertical blank.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vblank {
    /// Its sequence number on the CRTC.
    pub sequence: u32,
    /// Its own time, as the driver stamps it, in nanoseconds.
    pub time_ns: i64,
    /// When its handler ran, on the trace's clock, in nanoseconds.
    pub handled_ns: i64,
    /// Whether the driver read the time from the scanout position.
    pub high_precision: bool,
}

impl Vblank {
    /// How late its handler ran after the blank's own time, in
    /// nanoseconds: the harness's clock error at that blank.
    #[must_use]
    pub const fn lateness_ns(&self) -> i64 {
        self.handled_ns.saturating_sub(self.time_ns)
    }
}

/// A flip: a commit, or several, latched at a vertical blank.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flip {
    /// The sequence of the blank it latched at.
    pub sequence: u32,
    /// When its event was delivered, on the trace's clock, in nanoseconds.
    pub delivered_ns: i64,
    /// When the last commit it latched was submitted, in nanoseconds; none
    /// where no commit was seen before it.
    pub committed_ns: Option<i64>,
    /// Whether it latched a new frame on the primary plane.
    pub new_frame: bool,
    /// When the commit that set that frame was submitted, in nanoseconds.
    pub frame_submitted_ns: Option<i64>,
}

/// One output's frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// The CRTC's index; none where nothing flipped and no blank was seen.
    pub crtc: Option<u32>,
    /// The primary plane; none where no plane changed its framebuffer more
    /// often than every other.
    pub primary: Option<u64>,
    /// Its vertical blanks, in order.
    pub vblanks: Vec<Vblank>,
    /// Its flips, in order.
    pub flips: Vec<Flip>,
    /// Atomic commits whose return the trace does not hold, but the last
    /// one, which the end of the recording may cut.
    pub unreturned: u64,
}

atomos_error::error! {
    /// Why no output's frames are made of a trace.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refused {
        /// More than one CRTC flipped.
        #[error(
            "CRTCs {first} and {second} both flipped, and the trace does not say which plane is \
             whose; a reference animation runs on one output"
        )]
        SeveralOutputs {
            /// One CRTC.
            first: u32,
            /// Another.
            second: u32,
        },
        /// More than one CRTC had vertical blanks and none flipped.
        #[error("CRTCs {first} and {second} both had blanks and neither flipped")]
        SeveralIdle {
            /// One CRTC.
            first: u32,
            /// Another.
            second: u32,
        },
        /// The CRTC's blanks or flips go back, or span half the counter's
        /// range or more: no counter of the kernel's does in a recording.
        #[error(
            "sequence {after} follows {before} on the CRTC, back or half the counter's range on, \
             which a recording's blanks and flips never are"
        )]
        Sequences {
            /// The sequence it went from: the one before, or the first.
            before: u32,
            /// The sequence it went to.
            after: u32,
        },
    }
}

/// A commit seen in the trace, in force.
#[derive(Debug, Clone, Default)]
struct Commit {
    submitted_ns: i64,
    sets: Vec<(u64, u64)>,
}

/// An atomic commit begun and not returned yet.
#[derive(Debug, Clone)]
struct Open {
    flags: u32,
    commit: Commit,
    /// How many flips had been delivered when it began.
    flips_before: usize,
}

/// A flip with the commits it latched, before the primary plane is known.
#[derive(Debug, Clone)]
struct Latched {
    crtc: u32,
    sequence: u32,
    delivered_ns: i64,
    commits: Vec<Commit>,
}

/// Give a commit that returned to its flip: a nonblocking one is the next
/// flip's, still `pending`; a blocking one returns after the flip it
/// waited for, the first since it began, among whose commits it goes in
/// the order they began.
fn latch(ended: Open, latched: &mut [Latched], pending: &mut Vec<Commit>) {
    let flip = if ended.flags & NONBLOCK == 0 {
        latched.get_mut(ended.flips_before)
    } else {
        None
    };
    match flip {
        Some(flip) => {
            let at = flip
                .commits
                .partition_point(|commit| commit.submitted_ns <= ended.commit.submitted_ns);
            flip.commits.insert(at, ended.commit);
        }
        None => pending.push(ended.commit),
    }
}

/// The output of a trace whose flips are on one CRTC, or with none, whose
/// blanks are.
///
/// # Errors
///
/// [`Refused`] where several CRTCs flipped, or none did and several had
/// blanks.
pub fn output(trace: &Trace) -> Result<Output, Refused> {
    let mut open: BTreeMap<u32, Open> = BTreeMap::new();
    let mut waits: Vec<(String, u32, u32)> = Vec::new();
    let mut pending: Vec<Commit> = Vec::new();
    let mut latched: Vec<Latched> = Vec::new();
    let mut blanks: Vec<(u32, Vblank)> = Vec::new();
    let mut unreturned = 0_u64;
    for event in &trace.events {
        match &event.kind {
            Kind::Vblank {
                crtc,
                sequence,
                time_ns,
                high_precision,
            } => blanks.push((
                *crtc,
                Vblank {
                    sequence: *sequence,
                    time_ns: *time_ns,
                    handled_ns: event.time_ns,
                    high_precision: *high_precision,
                },
            )),
            Kind::WaitQueued {
                client,
                crtc,
                sequence,
            } => waits.push((client.clone(), *crtc, *sequence)),
            Kind::Delivered {
                client,
                crtc,
                sequence,
            } => {
                let wait = waits.iter().position(|(waiting, on, until)| {
                    waiting == client && on == crtc && !is_before(*sequence, *until)
                });
                if let Some(wait) = wait {
                    waits.remove(wait);
                } else {
                    latched.push(Latched {
                        crtc: *crtc,
                        sequence: *sequence,
                        delivered_ns: event.time_ns,
                        commits: std::mem::take(&mut pending),
                    });
                }
            }
            Kind::PlaneFramebuffer { plane, framebuffer } => match open.get_mut(&event.pid) {
                Some(begun) => begun.commit.sets.push((*plane, *framebuffer)),
                None => pending.push(Commit {
                    submitted_ns: event.time_ns,
                    sets: vec![(*plane, *framebuffer)],
                }),
            },
            Kind::AtomicCommit { flags } => {
                let begun = Open {
                    flags: *flags,
                    commit: Commit {
                        submitted_ns: event.time_ns,
                        sets: Vec::new(),
                    },
                    flips_before: latched.len(),
                };
                if open.insert(event.pid, begun).is_some() {
                    unreturned += 1;
                }
            }
            Kind::AtomicCommitted { result } => {
                if let Some(ended) = open.remove(&event.pid)
                    && ended.flags & TEST_ONLY == 0
                    && *result == 0
                {
                    latch(ended, &mut latched, &mut pending);
                }
            }
            Kind::Marker(_) | Kind::ForeignMarker(_) => {}
        }
    }
    // One commit cut by the end of the recording is no sign of a lost
    // return; more are.
    unreturned += u64::try_from(open.len().saturating_sub(1)).unwrap_or(u64::MAX);
    let crtc = one_crtc(&latched, &blanks)?;
    let vblanks: Vec<Vblank> = blanks
        .into_iter()
        .filter(|(on, _)| Some(*on) == crtc)
        .map(|(_, vblank)| vblank)
        .collect();
    counted_on(vblanks.iter().map(|vblank| vblank.sequence))?;
    counted_on(latched.iter().map(|flip| flip.sequence))?;
    let primary = primary(&latched);
    Ok(Output {
        crtc,
        primary,
        vblanks,
        flips: flips(&latched, primary),
        unreturned,
    })
}

impl Output {
    /// The blank of `sequence`, where the trace holds it.
    #[must_use]
    pub fn vblank(&self, sequence: u32) -> Option<&Vblank> {
        self.vblanks
            .binary_search_by(|vblank| order(vblank.sequence, sequence))
            .ok()
            .and_then(|found| self.vblanks.get(found))
    }

    /// The new frames among the flips.
    pub fn new_frames(&self) -> impl Iterator<Item = &Flip> {
        self.flips.iter().filter(|flip| flip.new_frame)
    }

    /// The refresh period the blanks keep, in nanoseconds: the median of
    /// the times between blanks one sequence apart. None with fewer than
    /// two such blanks.
    #[must_use]
    pub fn refresh_ns(&self) -> Option<i64> {
        let periods: Vec<i64> = self
            .vblanks
            .windows(2)
            .filter(|pair| blanks_between(pair[0].sequence, pair[1].sequence) == 1)
            .map(|pair| pair[1].time_ns.saturating_sub(pair[0].time_ns))
            .collect();
        atomos_statistics::Sample::of_integers(&periods)
            .ok()
            .as_ref()
            .map(atomos_statistics::Sample::median_rounded)
    }

    /// How late the blanks' handlers ran, in nanoseconds, in the blanks'
    /// order.
    #[must_use]
    pub fn handler_lateness_ns(&self) -> Vec<i64> {
        self.vblanks.iter().map(Vblank::lateness_ns).collect()
    }
}

/// Whether sequence `a` comes before `b`, counting as the kernel's 32-bit
/// counter wraps: within half its range.
#[must_use]
pub const fn is_before(a: u32, b: u32) -> bool {
    a != b && b.wrapping_sub(a) < 1 << 31
}

/// How many blanks `later` is after `earlier`, counting as the counter
/// wraps.
#[must_use]
pub const fn blanks_between(earlier: u32, later: u32) -> u32 {
    later.wrapping_sub(earlier)
}

/// Whether `sequence` lies from `first` to `last`, both counted.
#[must_use]
pub const fn within(sequence: u32, first: u32, last: u32) -> bool {
    !is_before(sequence, first) && !is_before(last, sequence)
}

/// Refuse `sequences` that go back, or whose span from the first reaches
/// half the counter's range.
fn counted_on(mut sequences: impl Iterator<Item = u32>) -> Result<(), Refused> {
    let Some(first) = sequences.next() else {
        return Ok(());
    };
    let mut before = first;
    let mut span = 0_u64;
    for after in sequences {
        if is_before(after, before) {
            return Err(Refused::Sequences { before, after });
        }
        span += u64::from(blanks_between(before, after));
        if span >= 1 << 31 {
            return Err(Refused::Sequences {
                before: first,
                after,
            });
        }
        before = after;
    }
    Ok(())
}

/// Sequences in the counter's order.
fn order(a: u32, b: u32) -> std::cmp::Ordering {
    if a == b {
        std::cmp::Ordering::Equal
    } else if is_before(a, b) {
        std::cmp::Ordering::Less
    } else {
        std::cmp::Ordering::Greater
    }
}

/// The CRTC whose frames are made: the one that flipped, or with no flip,
/// the one with blanks.
fn one_crtc(latched: &[Latched], blanks: &[(u32, Vblank)]) -> Result<Option<u32>, Refused> {
    let flipped = distinct(latched.iter().map(|flip| flip.crtc));
    if let [first, second, ..] = flipped[..] {
        return Err(Refused::SeveralOutputs { first, second });
    }
    if let Some(crtc) = flipped.first() {
        return Ok(Some(*crtc));
    }
    let blanking = distinct(blanks.iter().map(|(crtc, _)| *crtc));
    match blanking[..] {
        [first, second, ..] => Err(Refused::SeveralIdle { first, second }),
        _ => Ok(blanking.first().copied()),
    }
}

/// The distinct values, in order.
fn distinct(values: impl Iterator<Item = u32>) -> Vec<u32> {
    let mut seen: Vec<u32> = values.collect();
    seen.sort_unstable();
    seen.dedup();
    seen
}

/// The plane whose framebuffer changed most often in the commits the flips
/// latched, from one it was seen with to another; none where none changed,
/// or another changed as often.
fn primary(latched: &[Latched]) -> Option<u64> {
    let mut shown: BTreeMap<u64, u64> = BTreeMap::new();
    let mut changes: BTreeMap<u64, u64> = BTreeMap::new();
    for (plane, framebuffer) in latched
        .iter()
        .flat_map(|flip| &flip.commits)
        .flat_map(|commit| &commit.sets)
    {
        if let Some(before) = shown.insert(*plane, *framebuffer)
            && before != *framebuffer
        {
            *changes.entry(*plane).or_default() += 1;
        }
    }
    let most = changes.values().copied().max()?;
    let mut leaders = changes.iter().filter(|(_, count)| **count == most);
    let (plane, _) = leaders.next()?;
    leaders.next().is_none().then_some(*plane)
}

/// The flips, each judged against what the primary plane showed before it.
fn flips(latched: &[Latched], primary: Option<u64>) -> Vec<Flip> {
    let mut shown = None;
    latched
        .iter()
        .map(|flip| {
            let before = shown;
            let mut frame_submitted_ns = None;
            for commit in &flip.commits {
                for (plane, framebuffer) in &commit.sets {
                    if Some(*plane) == primary {
                        shown = Some(*framebuffer);
                        frame_submitted_ns = Some(commit.submitted_ns);
                    }
                }
            }
            let new_frame = shown != before && shown.is_some_and(|framebuffer| framebuffer != 0);
            Flip {
                sequence: flip.sequence,
                delivered_ns: flip.delivered_ns,
                committed_ns: flip.commits.last().map(|commit| commit.submitted_ns),
                new_frame,
                frame_submitted_ns: frame_submitted_ns.filter(|_| new_frame),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::{Flip, Refused, Vblank, blanks_between, is_before, output};
    use crate::trace::{Event, Kind, NONBLOCK, TEST_ONLY, Trace};

    /// A trace of `events`, each `(pid, time in microseconds, kind)`.
    fn traced(events: Vec<(u32, i64, Kind)>) -> Trace {
        Trace {
            written: 0,
            kept: 0,
            losses: 0,
            events: events
                .into_iter()
                .map(|(pid, time_us, kind)| Event {
                    task: "t".to_owned(),
                    pid,
                    cpu: 0,
                    time_ns: time_us * 1000,
                    kind,
                })
                .collect(),
        }
    }

    fn blank(crtc: u32, sequence: u32, time_us: i64) -> (u32, i64, Kind) {
        (
            0,
            time_us + 30,
            Kind::Vblank {
                crtc,
                sequence,
                time_ns: time_us * 1000,
                high_precision: false,
            },
        )
    }

    fn delivered(crtc: u32, sequence: u32, time_us: i64) -> (u32, i64, Kind) {
        (
            0,
            time_us,
            Kind::Delivered {
                client: "c".to_owned(),
                crtc,
                sequence,
            },
        )
    }

    fn set(pid: u32, time_us: i64, plane: u64, framebuffer: u64) -> (u32, i64, Kind) {
        (pid, time_us, Kind::PlaneFramebuffer { plane, framebuffer })
    }

    fn commit(pid: u32, time_us: i64, flags: u32) -> (u32, i64, Kind) {
        (pid, time_us, Kind::AtomicCommit { flags })
    }

    fn committed(pid: u32, time_us: i64, result: i32) -> (u32, i64, Kind) {
        (pid, time_us, Kind::AtomicCommitted { result })
    }

    #[test]
    fn a_commit_that_changes_the_primary_plane_is_a_new_frame_at_its_flip() {
        let trace = traced(vec![
            blank(0, 10, 1000),
            commit(7, 1100, 0x201),
            set(7, 1101, 0xa, 0x100),
            set(7, 1102, 0xc, 0x900),
            committed(7, 1150, 0),
            blank(0, 11, 17_666),
            delivered(0, 11, 17_700),
            commit(7, 18_000, 0x201),
            set(7, 18_001, 0xa, 0x200),
            set(7, 18_002, 0xc, 0x900),
            committed(7, 18_050, 0),
            blank(0, 12, 34_333),
            delivered(0, 12, 34_350),
            commit(7, 35_000, 0x201),
            committed(7, 35_010, 0),
            delivered(0, 13, 51_020),
        ]);
        let output = output(&trace).expect("one output");
        assert_eq!(output.crtc, Some(0));
        assert_eq!(output.primary, Some(0xa));
        assert_eq!(output.unreturned, 0);
        assert_eq!(
            output.vblanks,
            [
                Vblank {
                    sequence: 10,
                    time_ns: 1_000_000,
                    handled_ns: 1_030_000,
                    high_precision: false,
                },
                Vblank {
                    sequence: 11,
                    time_ns: 17_666_000,
                    handled_ns: 17_696_000,
                    high_precision: false,
                },
                Vblank {
                    sequence: 12,
                    time_ns: 34_333_000,
                    handled_ns: 34_363_000,
                    high_precision: false,
                },
            ]
        );
        assert_eq!(output.vblanks[0].lateness_ns(), 30_000);
        assert_eq!(output.handler_lateness_ns(), [30_000; 3]);
        // The median of the two periods, 16,666,000 and 16,667,000 ns: their
        // mean (decision 0343).
        assert_eq!(output.refresh_ns(), Some(16_666_500));
        assert_eq!(
            output.flips,
            [
                Flip {
                    sequence: 11,
                    delivered_ns: 17_700_000,
                    committed_ns: Some(1_100_000),
                    new_frame: true,
                    frame_submitted_ns: Some(1_100_000),
                },
                Flip {
                    sequence: 12,
                    delivered_ns: 34_350_000,
                    committed_ns: Some(18_000_000),
                    new_frame: true,
                    frame_submitted_ns: Some(18_000_000),
                },
                // A commit that moved the cursor alone: a flip, no frame.
                Flip {
                    sequence: 13,
                    delivered_ns: 51_020_000,
                    committed_ns: Some(35_000_000),
                    new_frame: false,
                    frame_submitted_ns: None,
                },
            ]
        );
        assert_eq!(output.new_frames().count(), 2);
        assert_eq!(
            output.vblank(12).map(|vblank| vblank.time_ns),
            Some(34_333_000)
        );
        assert_eq!(output.vblank(9), None);
        assert_eq!(output.vblank(13), None);
    }

    #[test]
    fn a_test_only_or_failed_commit_puts_nothing_on_the_screen() {
        let trace = traced(vec![
            commit(7, 10, 0),
            set(7, 11, 0xa, 0x50),
            committed(7, 12, 0),
            delivered(0, 0, 50),
            commit(7, 100, 0),
            set(7, 101, 0xa, 0x100),
            committed(7, 102, 0),
            delivered(0, 1, 200),
            commit(7, 300, TEST_ONLY),
            set(7, 301, 0xa, 0x200),
            committed(7, 302, 0),
            commit(7, 303, 0x201),
            set(7, 304, 0xa, 0x300),
            committed(7, 305, -22),
            delivered(0, 2, 400),
        ]);
        let output = output(&trace).expect("one output");
        assert!(output.flips[1].new_frame);
        assert!(!output.flips[2].new_frame, "{:?}", output.flips[2]);
        assert_eq!(output.flips[2].committed_ns, None);
    }

    #[test]
    fn a_blocking_commit_that_returns_after_its_flip_is_that_flip_s() {
        let trace = traced(vec![
            commit(7, 100, 0x400),
            set(7, 101, 0xa, 0x100),
            delivered(0, 1, 200),
            committed(7, 201, 0),
            commit(7, 202, 0x400),
            set(7, 203, 0xa, 0x200),
            // A legacy cursor commit of another thread, after the blocking
            // one began: both are the flip's, in the order they began.
            set(9, 204, 0xc, 0x900),
            delivered(0, 2, 300),
            committed(7, 301, 0),
        ]);
        let output = output(&trace).expect("one output");
        let flips: Vec<(bool, Option<i64>)> = output
            .flips
            .iter()
            .map(|flip| (flip.new_frame, flip.frame_submitted_ns))
            .collect();
        assert_eq!(flips, [(true, Some(100_000)), (true, Some(202_000))]);
        assert_eq!(output.flips[1].committed_ns, Some(204_000));
    }

    #[test]
    fn a_nonblocking_commit_is_the_first_flip_s_after_its_return() {
        let trace = traced(vec![
            commit(7, 10, NONBLOCK),
            set(7, 11, 0xa, 0x50),
            committed(7, 12, 0),
            delivered(0, 0, 50),
            // The flip before it is delivered while it is under way.
            commit(7, 100, NONBLOCK),
            delivered(0, 1, 150),
            set(7, 160, 0xa, 0x100),
            committed(7, 170, 0),
            delivered(0, 2, 200),
        ]);
        let output = output(&trace).expect("one output");
        let flips: Vec<(u32, bool, Option<i64>)> = output
            .flips
            .iter()
            .map(|flip| (flip.sequence, flip.new_frame, flip.frame_submitted_ns))
            .collect();
        assert_eq!(
            flips,
            [
                (0, true, Some(10_000)),
                (1, false, None),
                (2, true, Some(100_000))
            ]
        );
    }

    #[test]
    fn blanks_or_flips_that_go_back_or_span_half_the_counter_are_refused() {
        let back = traced(vec![blank(0, 5, 100), blank(0, 3, 117)]);
        assert_eq!(
            output(&back),
            Err(Refused::Sequences {
                before: 5,
                after: 3,
            })
        );
        let flipped_back = traced(vec![delivered(0, 10, 100), delivered(0, 5, 117)]);
        assert_eq!(
            output(&flipped_back),
            Err(Refused::Sequences {
                before: 10,
                after: 5,
            })
        );
        let wide = traced(vec![
            blank(0, 0, 100),
            blank(0, 1 << 30, 117),
            blank(0, 1 << 31, 134),
        ]);
        assert_eq!(
            output(&wide),
            Err(Refused::Sequences {
                before: 0,
                after: 1 << 31,
            })
        );
        // A blank said twice, as a spurious interrupt does, and flips at
        // one blank, go on.
        let again = traced(vec![
            blank(0, 5, 100),
            blank(0, 5, 101),
            delivered(0, 5, 102),
            delivered(0, 5, 103),
        ]);
        assert_eq!(output(&again).map(|output| output.vblanks.len()), Ok(2));
        assert_eq!(
            Refused::Sequences {
                before: 5,
                after: 3,
            }
            .to_string(),
            "sequence 3 follows 5 on the CRTC, back or half the counter's range on, which a \
             recording's blanks and flips never are"
        );
    }

    #[test]
    fn a_plane_whose_framebuffer_never_changed_is_no_primary() {
        // An idle scene whose pointer moves: the cursor's commits set its
        // one framebuffer again and again.
        let trace = traced(vec![
            commit(7, 100, NONBLOCK),
            set(7, 101, 0xc, 0x900),
            committed(7, 102, 0),
            delivered(0, 1, 200),
            commit(7, 300, NONBLOCK),
            set(7, 301, 0xc, 0x900),
            committed(7, 302, 0),
            delivered(0, 2, 400),
        ]);
        let output = output(&trace).expect("one output");
        assert_eq!(output.primary, None);
        assert_eq!(output.flips.len(), 2);
        assert_eq!(output.new_frames().count(), 0);
        assert_eq!(output.flips[1].committed_ns, Some(300_000));
    }

    #[test]
    fn a_framebuffer_set_outside_an_atomic_commit_is_a_legacy_commit() {
        // modetest's page flips: drmModePageFlip, no atomic ioctl.
        let trace = traced(vec![
            set(5, 100, 0xa, 0x100),
            delivered(0, 1, 200),
            set(5, 300, 0xa, 0x200),
            delivered(0, 2, 400),
            set(5, 500, 0xa, 0),
            delivered(0, 3, 600),
        ]);
        let output = output(&trace).expect("one output");
        let new: Vec<bool> = output.flips.iter().map(|flip| flip.new_frame).collect();
        // Taking the plane's framebuffer away shows no frame.
        assert_eq!(new, [true, true, false]);
        assert_eq!(output.flips[1].frame_submitted_ns, Some(300_000));
    }

    #[test]
    fn an_event_that_answers_a_vblank_wait_is_no_flip() {
        let trace = traced(vec![
            (
                3,
                100,
                Kind::WaitQueued {
                    client: "w".to_owned(),
                    crtc: 0,
                    sequence: 5,
                },
            ),
            (
                0,
                200,
                Kind::Delivered {
                    client: "w".to_owned(),
                    crtc: 0,
                    sequence: 5,
                },
            ),
            (
                0,
                300,
                Kind::Delivered {
                    client: "w".to_owned(),
                    crtc: 0,
                    sequence: 6,
                },
            ),
        ]);
        let output = output(&trace).expect("one output");
        let sequences: Vec<u32> = output.flips.iter().map(|flip| flip.sequence).collect();
        assert_eq!(sequences, [6]);
        // A wait for a later blank is not answered by an earlier one.
        let early = traced(vec![
            (
                3,
                100,
                Kind::WaitQueued {
                    client: "w".to_owned(),
                    crtc: 0,
                    sequence: 9,
                },
            ),
            delivered(0, 8, 200),
            (
                0,
                300,
                Kind::Delivered {
                    client: "w".to_owned(),
                    crtc: 0,
                    sequence: 8,
                },
            ),
        ]);
        assert_eq!(output_flips(&early), 2);
    }

    fn output_flips(trace: &Trace) -> usize {
        output(trace).map_or(0, |output| output.flips.len())
    }

    #[test]
    fn a_commit_whose_return_is_lost_is_counted() {
        let trace = traced(vec![
            commit(7, 100, 0),
            commit(7, 200, 0),
            commit(8, 300, 0),
            commit(9, 400, 0),
            committed(10, 500, 0),
        ]);
        // The first was begun again before it returned; of the three still
        // open at the end, one may be cut by the recording's end.
        assert_eq!(output(&trace).expect("no output").unreturned, 3);
    }

    #[test]
    fn two_planes_that_changed_equally_often_leave_the_primary_unknown() {
        let trace = traced(vec![
            set(5, 100, 0xa, 0x100),
            set(5, 101, 0xb, 0x200),
            delivered(0, 1, 200),
        ]);
        let output = output(&trace).expect("one output");
        assert_eq!(output.primary, None);
        assert!(!output.flips[0].new_frame);
    }

    #[test]
    fn several_outputs_are_refused_and_one_idle_output_is_its_blanks() {
        let flipping = traced(vec![delivered(0, 1, 100), delivered(1, 1, 200)]);
        assert_eq!(
            output(&flipping),
            Err(Refused::SeveralOutputs {
                first: 0,
                second: 1,
            })
        );
        let idle = traced(vec![blank(2, 1, 100), blank(3, 1, 200)]);
        assert_eq!(
            output(&idle),
            Err(Refused::SeveralIdle {
                first: 2,
                second: 3,
            })
        );
        let one = output(&traced(vec![blank(2, 1, 100)])).expect("one output");
        assert_eq!(
            (one.crtc, one.flips.len(), one.vblanks.len()),
            (Some(2), 0, 1)
        );
        let nothing = output(&traced(Vec::new())).expect("no output");
        assert_eq!((nothing.crtc, nothing.primary), (None, None));
        // Blanks of another CRTC than the flipping one are not its.
        let mixed = output(&traced(vec![blank(1, 1, 50), delivered(0, 1, 100)])).expect("one");
        assert_eq!(mixed.vblanks, []);
        assert!(
            Refused::SeveralOutputs {
                first: 0,
                second: 1,
            }
            .to_string()
            .starts_with("CRTCs 0 and 1 both flipped")
        );
        assert_eq!(
            Refused::SeveralIdle {
                first: 2,
                second: 3,
            }
            .to_string(),
            "CRTCs 2 and 3 both had blanks and neither flipped"
        );
    }

    #[test]
    fn sequences_are_ordered_across_the_counter_s_wrap() {
        assert!(is_before(u32::MAX, 0));
        assert!(!is_before(0, u32::MAX));
        assert!(!is_before(5, 5));
        assert_eq!(blanks_between(u32::MAX, 1), 2);
        let trace = traced(vec![blank(0, u32::MAX, 100), blank(0, 0, 117)]);
        let output = output(&trace).expect("one output");
        assert!(output.vblank(0).is_some() && output.vblank(u32::MAX).is_some());
        assert_eq!(output.refresh_ns(), Some(17_000));
        // Blanks not one sequence apart say no period.
        let apart = super::output(&traced(vec![blank(0, 1, 100), blank(0, 3, 133)])).expect("one");
        assert_eq!(apart.refresh_ns(), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_flip_is_a_delivered_event_and_frames_are_among_flips(
            script in proptest::collection::vec((0_u8..6, 0_u32..3, any::<bool>()), 0..80)
        ) {
            let mut events = Vec::new();
            let mut sequence = 0;
            for (step, (kind, value, flag)) in script.into_iter().enumerate() {
                let time = i64::try_from(step).unwrap_or(0) * 100;
                events.push(match kind {
                    0 => set(1, time, u64::from(value), u64::from(flag)),
                    1 => commit(1, time, if flag { TEST_ONLY } else { 0 }),
                    2 => committed(1, time, i32::from(flag)),
                    3 => {
                        sequence += 1;
                        delivered(0, sequence, time)
                    }
                    4 => blank(0, sequence, time),
                    _ => (2, time, Kind::WaitQueued { client: "c".to_owned(), crtc: 0, sequence }),
                });
            }
            let delivered_events = events.iter().filter(|(_, _, kind)| matches!(kind, Kind::Delivered { .. })).count();
            let made = output(&traced(events));
            prop_assert!(made.is_ok(), "{:?}", made);
            if let Ok(output) = made {
                prop_assert!(output.flips.len() <= delivered_events);
                prop_assert!(output.new_frames().all(|flip| flip.frame_submitted_ns.is_some()));
                prop_assert!(output.primary.is_some() || output.new_frames().count() == 0);
                prop_assert_eq!(output.crtc.is_some(), !output.flips.is_empty() || !output.vblanks.is_empty());
            }
        }
    }
}
