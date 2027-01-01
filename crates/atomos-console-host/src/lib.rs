// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Console's host-spawn service, `atomos-console-host`: the person's
//! shell started on the host for the Console, whose window is sandboxed
//! (the desktop's rulebook, R22.16; DQ-23, decided in the confinement
//! architecture, Q-575 and Q-576).
//!
//! ## Why a service
//!
//! The Console's window runs in the atomos sandbox, like every app, and
//! what the person runs in it runs in the person's own session, unconfined
//! (R18.4). Upstream starts the shell itself, as a child of its window
//! (`vte_pty_spawn`), and under Flatpak through `flatpak-spawn --host`,
//! a door any sandboxed app with the permission can open. Here the window
//! starts nothing: it asks this service, a user service of the person's
//! own, which checks who asks and starts the shell -- never another
//! program than the person's shell or the command the Console was asked to
//! run -- and hands back only the terminal.
//!
//! ## What it does
//!
//! On [`atomos_console_model::interface::OPEN`] the service:
//!
//! 1. identifies the caller by the descriptor the bus hands it
//!    (`GetConnectionCredentials`' `ProcessFD`), never by a bus name or a
//!    process number alone, and requires the unit the person's service
//!    manager places it in to be the Console's own app unit, not
//!    transient, its unit file and drop-ins under `/usr` ([`caller`],
//!    R22.35);
//! 2. opens a pseudo-terminal through `/dev/ptmx` on the host's `devpts`;
//! 3. asks the person's service manager to start the shell as a unit of
//!    its own (`StartTransientUnit`): its terminal the pseudo-terminal's
//!    terminal side, which systemd opens as the shell's controlling
//!    terminal in a session of its own, in `app.slice`, alive as long as a
//!    process of it is ([`shell`]);
//! 4. waits until systemd has executed the shell, and answers with the
//!    pseudo-terminal's controlling side, a descriptor the bus passes, and
//!    the unit's name;
//! 5. watches the unit, and says the end of its shell -- its main process,
//!    though a job it left behind may hold the terminal open -- with how
//!    it ended ([`atomos_console_model::interface::EXITED_SIGNAL`]).
//!
//! The window then reads and writes the descriptor as VTE reads any
//! pseudo-terminal. It never sees the shell's process, which is in no
//! namespace of the sandbox's.
//!
//! On [`atomos_console_model::interface::INSPECT`], asked when a terminal's contents changed and
//! before a tab closes, the service reads the processes of a shell's unit
//! and answers the status upstream shows as the header's colour -- another
//! user's rights, another machine, a container -- and the commands running
//! beside the shell, which a close would end ([`inspect`]).
//!
//! The service keeps no state but the shells it watches: a shell is its
//! unit, named in every call. It exits after a minute without a call once
//! no shell it started runs ([`service::IDLE`]), and the bus starts it
//! again on the next. It takes no word of its own; its command line's
//! tree, by which `main` reads its words first, is [`command_line`].

#![forbid(unsafe_code)]

pub mod caller;
pub mod command_line;
pub mod inspect;
pub mod journal;
pub mod manager;
pub mod service;
pub mod shell;
