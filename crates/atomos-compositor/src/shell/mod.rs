// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell: its components, each a process of its own in a system unit
//! of its own, and what they are told and ask over atomos's private
//! protocol, `atomos_shell_v1` (`atomos_wayland::shell`), once the
//! compositor granted each its role by its unit ([`grant`]).
//!
//! gnome-shell is one process with Mutter; here the top bar, the overview
//! with its search and dock, the window switcher and the close dialog are
//! each a GTK 4 process (`atomos-shell`, the rulebook's R22.38), so that a
//! crash of one leaves the compositor and the others running and the
//! crashed one comes back. Each is a unit of the system's service manager,
//! run as the person in the person's session slice, started with the
//! session and stopped with it, and started again by its unit whenever it
//! ends by itself -- after 100 ms, the waits growing to 5 s and never given
//! up, counted afresh by each session (desktop-quality ST-1, ST-2) --
//! never by the compositor (decision D-20261222-2030). One that hangs
//! instead -- its main loop held, so that it does not answer the
//! compositor's ping -- is ended through the pidfd the kernel named as it
//! connected, and its unit starts it again the same way
//! (`desktop::liveness`). The components are `atomos_programs::SHELL_PARTS`.
//! The compositor draws the windows' pictures in the overview itself, so
//! that no window's content ever leaves it; a component draws only its own
//! widgets, placed by its role.
//!
//! In greeter mode the compositor serves no component but the greeter, the
//! login screen, a unit of its own granted the greeter's role by that unit
//! as a component is by its own ([`grant`]); it starts no program in any
//! mode.

pub mod grant;
