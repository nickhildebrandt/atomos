// SPDX-License-Identifier: Apache-2.0

//! The atomos Desktop's test harness. A test of an app's window runs in a
//! [`harness`] of its own: a `harness = false` target whose process starts a
//! headless Wayland [`display`] and a private session bus, and runs the tests
//! again in a child process that sees nothing of the machine's own session --
//! its environment written whole, its settings in memory, its fonts pinned --
//! on the one thread GTK was started on, whose main loop a test turns
//! until what it waits for has happened, woken by the dispatch that brings
//! it -- the one event-driven [`wait`] of every window test. In
//! it a widget's rendering is held to its reference [`picture`], its
//! [`accessibility`] tree is read and asserted, a label [`colour`] measured
//! as drawn against libadwaita's and by its contrast, an app's
//! [`translations`] are compiled for the language a test shows it in and
//! held to the template its sources make, its settings schema and its
//! resource bundle held to what GLib's compilers make of them
//! ([`compiled`]), and what it asks of the
//! [`session`]'s services -- the session manager's inhibitions,
//! notifications -- is answered by fakes and read back, the [`sound`]
//! devices both the shell and the Settings show one machine's, as what a launcher
//! asks an app by D-Bus [`activation`] is, and an app's [`search`] provider
//! is asked as the shell asks it, and a signal whose handler returns an
//! object is [`emitted`] as libadwaita emits it; what it says to its
//! [`journal`] is kept,
//! and waited for by the entry a test names; a person's keys reach a text
//! entry as [`typing`] presses them, and GTK's file [`chooser`] is answered
//! as a person answers it, once it shows its folder. A component of the
//! shell, started as its unit starts it, is served by a test [`world`]: a
//! compositor of the server library alone, listening under a name in the
//! test's directory.
//! A picture an app decodes is decoded by the [`decode_helper`]'s
//! stand-in, which speaks the decode helper's protocol on its channel.
//!
//! An app is held to the rulebook's interaction patterns (§23) by checks
//! that each say what breaks a rule, one sentence each, so that a test
//! asserts the list empty: its primary [`menu`], every command's
//! [`label`], its [`keys`], its
//! [`layout`] -- the widths its breakpoints name, and its window at the
//! smallest size with nothing GTK [`warnings`] of -- its window in the
//! [`pseudolocale`], nothing cut and nothing left in English, its page of the
//! [`manual`], its long work's [`operations`] indicator, its [`sidebar`]
//! and its panes beside the content ([`utility_pane`]),
//! the one [`motion`] of every stack and revealer and, in an app of
//! locations, its path bar ([`location`]); its [`activation`], by which
//! every launcher reaches it on the bus; its [`command_line`], every start
//! line of its read by its tree; and the [`properties`] it declares, each
//! change of its live objects told once. Every app makes them all in one
//! call, [`conformance`]. A program that reads its own words by its tree --
//! the shell today, every app once the own application library reads
//! theirs (05-uiapplication1) -- is held to its answers to `--help`,
//! `--version` and an unknown word as well, as every program of atomos is
//! (`atomos_testkit::command_line::unanswered`).
//!
//! While GTK still draws, a run of the window targets can record the
//! look's references ([`mod@reference`]) instead of judging: every view
//! they reach, as the person's session draws it.
//!
//! The harness is only ever a development dependency (§5d rule 3), as
//! `atomos-testkit` is, whose timeouts it waits by; it says what failed by
//! returning it, and a test's `main` stops on it.

#![forbid(unsafe_code)]

pub mod accessibility;
pub mod activation;
pub mod chooser;
pub mod colour;
pub mod command_line;
pub mod compiled;
pub mod conformance;
pub mod decode_helper;
pub mod display;
pub mod emitted;
pub mod harness;
pub mod journal;
pub mod keys;
pub mod label;
pub mod layout;
pub mod location;
pub mod manual;
pub mod menu;
pub mod motion;
pub mod operations;
pub mod picture;
pub mod properties;
pub mod pseudolocale;
pub mod reference;
pub mod search;
pub mod session;
pub mod sidebar;
pub mod sound;
pub mod translations;
pub mod typing;
pub mod utility_pane;
pub mod wait;
pub mod warnings;
pub mod world;

mod widgets;
