// SPDX-License-Identifier: Apache-2.0

//! The hardware test harness of atomos (roadmap M22.33, decision 0263): the
//! program the test laptop -- or any machine under test -- runs as root to
//! answer claims about its hardware, each a record traced to its
//! requirements.
//!
//! The library holds the program whole, for its fuzz targets and its
//! integration tests to link (§5d rule 4), its command line's tree among it
//! ([`command_line`]), which the controller's tests read its start lines
//! by; `src/main.rs` reads the command line and hands it to [`command`].
//!
//! ## How it reaches the machine
//!
//! `cargo xtask machine` (`atomos-ci`) copies the program over SSH into
//! the machine's `/run/atomos-hardware-harness/`, a memory file system
//! that a reboot empties, starts it as a transient unit of root's, reads
//! its record and keeps it in the machine's trend file. Nothing of it is in
//! any image: no module installs it, and no image's file names it -- the
//! same as the test daemon, which is in test images alone (§5). The input
//! it injects goes through `/dev/uinput`, which only root opens; its
//! virtual devices end with the program.
//!
//! ## What it asks
//!
//! [`claims`], one module a claim: sleep and resume, power at idle, heat
//! under load, the compositor drawing on the GPU, its renderer and Mesa's
//! shader cache as its journal says them, a pointer's and a touchpad's
//! input to latch (the fluidity harness's measure, decision
//! 0225), the shell's animations, the apps' motions and Files' grid resized
//! a pixel a refresh at the display rate, the lid, the camera, the sound
//! card and Wi-Fi by SAE; the desktop at rest and its attack surface,
//! measured the same way on atomos and on GNOME for their comparison
//! ([`accounting`]); and each app's memory alone on the GPU against its
//! budget, and each app's start phase by phase -- the apps started alone,
//! one way for both ([`starts`]), opened as the person opens them, each
//! app's item in her overview's dock clicked by the harness's keyboard and
//! placing pointer ([`overview`], [`dock`], [`launcher`]), and stopped by
//! her own service manager, asked on its private socket ([`manager`]), and
//! their memory read from the kernel's files ([`memory`]); and what the
//! desktop holds in memory at rest (measurement 0389); and an NVIDIA card,
//! which no driver takes, asleep and cut from its power; and the desktop's
//! energy under a person's work -- typing into the text editor, scrolling
//! Files with a touchpad's two fingers ([`claims::workload`]) -- with every
//! power counter the machine keeps ([`power_counters`]) and a person's own
//! input told apart ([`seat`]); and what the kernel's delay accounting
//! costs its scheduler, a hand-over between two threads timed with it off
//! and on. Each reads the kernel's files -- and the
//! journal's -- through [`machine`], under a root a test lays out, and
//! acts on the machine through a seam its tests replace. The claims that
//! sleep the machine split each resume into its phases by the kernel's own
//! trace of it, recorded in a tracefs instance of the harness's own
//! ([`resume`]); `lid` splits the closing before the sleep from the same
//! trace ([`closing`]). The apps whose motions are judged are started anew
//! by the same manager ([`apps`]). A claim that acts in a person's session
//! waits for a quiet seat first, and one that starts the apps anew runs on
//! a marked test machine alone ([`guard`]); every key and button it
//! pressed is let go on every way out, a stopping signal included
//! ([`teardown`]). It changes none of the person's settings: a text
//! cursor's blink is told from the apps' motions by GTK's rhythm
//! ([`blink`]).
//!
//! ## What it records
//!
//! [`capture`], one module a topic: the firmware's versions, the display,
//! the frame traces, the input devices and the power files, written into
//! an archive only after a privacy check found no identifier of the
//! machine in any byte of it.
//!
//! ## What it says
//!
//! A [`record`] a claim, as a JSON line on its standard output and as a
//! structured entry in the machine's own journal ([`journal`]).

#![forbid(unsafe_code)]

pub mod accounting;
pub mod apps;
pub mod blink;
pub mod capture;
pub mod claims;
pub mod closing;
pub mod command;
pub mod command_line;
pub mod disk;
pub mod dock;
pub mod energy;
pub mod guard;
pub mod injection;
pub mod interrupts;
pub mod journal;
pub mod journal_reader;
pub mod launcher;
pub mod machine;
pub mod manager;
pub mod memory;
pub mod overview;
pub mod pace;
pub mod power_counters;
pub mod record;
pub mod resume;
pub mod seat;
pub mod session;
pub mod sleep;
pub mod starts;
pub mod teardown;
pub mod tpm;
