// SPDX-License-Identifier: GPL-3.0-or-later

//! What the top bar keeps of what the compositor tells it: the component
//! as it ships, `atomos-shell panel`, started under Valgrind's memcheck
//! (`atomos_testkit::retained`) as the compositor starts it -- its socket
//! at descriptor 3, its window on the harness's display -- and told by the
//! compositor's own server (`atomos-wayland`'s `ShellState`), over and
//! over, of windows that come and go, of the overview shown and left, and
//! of workspaces added and switched. Nothing it allocated for a window, an
//! overview or a workspace that is gone, no descriptor and no thread may
//! stay: whatever grows in every round is named by the stack that
//! allocated it.

use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};

use atomos_desktop_testkit::harness::Test;
use atomos_shell::application::IDENTIFIER;
use atomos_syscall::process::ChildStatus;
use atomos_testkit::retained::{LEAST_WARM_UP, Memcheck, SYMBOL_SERVERS, VALGRIND};
use atomos_testkit::timeout::Timeout;
use atomos_wayland::shell::Window as ServerWindow;
use atomos_wayland_protocols::role::ShellRole;

use crate::command_line::{ended_within, started_by};
use crate::protocol::World;
use crate::test;

pub(crate) fn retained_tests() -> Vec<Test> {
    vec![
        test(
            "retained::the_panel_keeps_nothing_of_windows_that_come_and_go",
            the_panel_keeps_nothing_of_windows_that_come_and_go,
        ),
        test(
            "retained::the_panel_keeps_nothing_of_the_overview_shown_and_left",
            the_panel_keeps_nothing_of_the_overview_shown_and_left,
        ),
        test(
            "retained::the_panel_keeps_nothing_of_workspaces_added_and_switched",
            the_panel_keeps_nothing_of_workspaces_added_and_switched,
        ),
    ]
}

/// The number of the process a pidfd names, as the kernel says it in the
/// descriptor's `fdinfo(5)`, read the one way (`atomos_peer::fdinfo`).
fn pid_of(pidfd: &OwnedFd) -> u32 {
    let said = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_peer::fdinfo::read(&said)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What the panel under memcheck keeps of `work`, done on `world`'s
/// server and pumped to it; the panel ended with its connection after.
fn retained(work: impl Fn(&mut World, u32)) {
    let memcheck = Memcheck::new().unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    let mut world = World::new();
    world.server.shell.workspaces(2, 0);
    let socket: OwnedFd = world.socket_for(ShellRole::Panel).into();
    let said = tempfile::tempfile().unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    // Valgrind, its words, the shell and its role.
    let words: Vec<_> = std::iter::once(VALGRIND.into())
        .chain(memcheck.words(env!("CARGO_BIN_EXE_atomos-shell")))
        .chain(["panel".into()])
        .collect();
    // As `Memcheck::command` starts a program: Valgrind fetches no symbols.
    let child = started_by(
        &words,
        &[SYMBOL_SERVERS],
        Some(socket.as_fd()),
        said.as_fd(),
    );
    // The copy left here reads nothing: it only counts what waits for the
    // panel to read.
    let panels_end = socket;
    let deadline = std::time::Instant::now() + Timeout::Start.duration();
    while world.server.bound == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the panel never bound the global: {}",
            memcheck.said()
        );
        world.pump();
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let mut repetition = 0;
    let retention = memcheck
        // The least warm-up is past what the bar fills once: its first
        // redraw's glyphs and style.
        .retention(pid_of(&child), LEAST_WARM_UP, || {
            repetition += 1;
            work(&mut world, repetition);
            read_by_the_panel(&panels_end, &memcheck);
        })
        .unwrap_or_else(|error| panic!("{}: {}", crate::said(&error), memcheck.said()));
    drop(panels_end);
    drop(world);
    let status = ended_within(&child, Timeout::Start);
    assert_eq!(status, ChildStatus::Exited(0), "{}", memcheck.said());
    assert_eq!(retention.kept, [], "{retention}{}", memcheck.said());
    assert_eq!(retention.spread, [], "{retention}{}", memcheck.said());
}

/// Returns once the panel read everything the compositor told it: one
/// repetition is taken in before the next is told, as a compositor tells
/// of one change at a time. Without it the repetitions of a whole round
/// wait in the socket while the panel, slowed by memcheck, catches up, and
/// the queue it reads them into grows with the round's length -- a burst,
/// not a leak. The kernel signals no socket emptied by its peer, so the
/// count is asked again each millisecond.
fn read_by_the_panel(panels_end: &OwnedFd, memcheck: &Memcheck) {
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while atomos_syscall::fs::ioctl_fionread(panels_end)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        > 0
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the panel never read what it was told: {}",
            memcheck.said()
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

fn the_panel_keeps_nothing_of_windows_that_come_and_go() {
    // Each repetition a new window, as the compositor numbers them: mapped,
    // focused, titled anew, closed, the focus gone with it.
    retained(|world, repetition| {
        let window = 100 + repetition;
        let shown = ServerWindow {
            app_id: IDENTIFIER.to_owned(),
            title: format!("Window {repetition}"),
            workspace: 0,
        };
        assert!(world.server.shell.window(window, &shown));
        world.server.shell.focus(window);
        world.pump();
        let retitled = ServerWindow {
            title: format!("Window {repetition}, again"),
            ..shown
        };
        assert!(world.server.shell.window(window, &retitled));
        world.pump();
        world.server.shell.window_closed(window);
        world.server.shell.focus(0);
        world.pump();
    });
}

fn the_panel_keeps_nothing_of_the_overview_shown_and_left() {
    retained(|world, _| {
        world.server.shell.overview(true);
        world.pump();
        world.server.shell.overview(false);
        world.pump();
    });
}

fn the_panel_keeps_nothing_of_workspaces_added_and_switched() {
    // A third workspace added and made active, then taken away again.
    retained(|world, _| {
        world.server.shell.workspaces(3, 2);
        world.pump();
        world.server.shell.workspaces(2, 0);
        world.pump();
    });
}
