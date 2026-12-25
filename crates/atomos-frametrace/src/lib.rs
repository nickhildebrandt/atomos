// SPDX-License-Identifier: Apache-2.0

//! The fluidity harness of the atomos Desktop (roadmap M22.31, decision
//! 0225; desktop-quality FL-3, FL-14, FL-15, FL-20 to FL-22): whether every
//! frame of an animation reached the screen, judged by the kernel alone.
//!
//! The library holds the harness whole; `cargo xtask frametrace` gives its
//! commands ([`command`]) their grammar, as every tool of the project lives
//! in the CI folder. Its fuzz targets and the desktop's QEMU suites
//! (roadmap M22.32) link it, and the suites' tests write their scenes with
//! [`scene`]; no crate of a build depends on it.
//!
//! ## What is read
//!
//! The kernel's own trace of the display ([`trace`]): DRM core's three
//! tracepoints -- every vertical blank handled, every vblank wait queued,
//! every event delivered to a client -- and three probes the recorder sets
//! ([`tracefs`]): which framebuffer an atomic commit put on which plane,
//! and each atomic commit's flags and result, so that a commit that only
//! tested a configuration, or failed, is told apart from one that flipped.
//! Nothing in the compositor is asked, so the judge is the same for any
//! compositor (the research measured Mutter and niri with it). Each line of
//! the trace is read by [`line`](mod@line), the one reader of tracefs's format, which
//! the hardware harness's trace of a resume is read by too.
//!
//! ## What is measured
//!
//! [`frames`] makes one output's vblanks and flips of the trace, and which
//! flips latched a new frame on its primary plane. [`run`] judges one run
//! of a reference animation: the new frames from its trigger for the
//! duration the test gives it, the vblanks in it on which no new frame was
//! latched (dropped) -- a stall of any length, the first frame after a mode
//! set excluded --, how long
//! before its vblank each frame was submitted (slack), the time from the
//! trigger to the first frame -- and whether the run is valid at all.
//! [`latency`] measures input to latch. [`batch`] judges the runs of an
//! animation together, twenty in the desktop's suites. Every measure is
//! said in the statistics of `atomos_statistics` (decision 0343): its
//! percentiles by one definition, and the latency and an app's start a
//! gate holds to a bound with the confidence sequence that says whether it
//! decides it. [`compositor`] holds the compositor's own frame records, as
//! `atomos-compositor-interface` reads them, to the kernel's trace.
//! [`suites`] holds the gates of the desktop's QEMU suites that count no
//! frames -- an app's start, a cycle of crashes -- with the noise model
//! they share: the host-load guard by which a run on a loaded host is
//! repeated and never judged.
//!
//! ## The noise model
//!
//! Each measure states what can make it wrong and how a run shows it
//! (the rulebook's R22.7):
//!
//! - A dropped frame is counted, not sampled: exact, as long as no event
//!   was lost (the trace's own accounting), the vblank interrupt stayed on
//!   (every sequence of the animation has its vblank), every commit's return was
//!   traced, and the guest's vblank handler ran on time. Its lateness --
//!   the trace's time of a vblank less the vblank's own -- is the clock
//!   error of the whole harness; a run where its 99th percentile passes
//!   500 microseconds is invalid, a host's noise and not a compositor's
//!   fault (FL-22).
//! - A frame submitted closer to its vblank than that lateness was latched
//!   by a virtual display that a real one might have missed: such frames
//!   are counted as marginal, and said.
//! - Slack and the trigger's first frame carry the trace's resolution, a
//!   microsecond, and the guest's scheduling; they are said as percentiles
//!   over a run, and gated over the batch's runs, never by one run's own
//!   percentiles: the first frame's 95th percentile across the runs
//!   against two refreshes, slack's median of the runs' medians against
//!   the last release's (a trend).
//! - Input to latch is a sample of random phases against the refresh: its
//!   95th percentile carries its confidence sequence ([`latency::Pooled`]),
//!   and a gate says whether its verdict is decisive at that confidence,
//!   which holds at whatever count of samples a run stops.
//!   Its answer is found by its time, not by what it carries, so a motion
//!   is measured in an idle scene alone and a key scene keeps the caret
//!   still, until the recorder probes the cursor's position (roadmap
//!   M22.102); a recording of it is invalid by the same rules as a run's.

#![forbid(unsafe_code)]

pub mod batch;
pub mod command;
pub mod compositor;
pub mod frames;
pub mod latency;
pub mod line;
pub mod marker;
pub mod run;
pub mod scene;
// The order statistics and the sign test of CONTRIBUTING §5d rule 45, kept
// beside `atomos_statistics` for the app memory claims and the archive
// reader's budgets until one way between them is made: the block
// 02-onesequentialrule carries them into it (ruled 2026-12-27).
pub mod statistics;
pub mod suites;
pub mod trace;
pub mod tracefs;
