// SPDX-License-Identifier: Apache-2.0

//! A kiosk's browser that loses a part of itself (kioskalive; QA on train K,
//! 2026-12-27). Chromium draws in a graphics process of its own and reaches
//! the network through a network service of its own, and its browser
//! process starts either again when it ends. A page already on the screen
//! is drawn again and reaches its server again once that happened: each
//! part found among the processes of the browser's unit by the argument
//! Chromium starts it with, ended by `SIGKILL` as the kernel ends what it
//! kills, its end waited for in Chromium's own line of it on the console,
//! and the page then asked to answer a key within [`Timeout::Start`].
//!
//! The page is the memory test's ([`super::kiosk_memory`]): it fetches the
//! name of each state from its server once the frame that first shows it was
//! presented, so that one answer proves both that the page is drawn and that
//! it reaches its server.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use atomos_testkit::timeout::Timeout;
use atomos_testkit_machines::qemu::plain;

use super::desktop_memory::lines_said;
use super::kiosk_memory::{ANSWERED, PageKiosk, Since, kiosk_uid, painted, pressed, program_group};
use super::kiosk_session::OneProgram;

/// A part of the browser that runs as a process of its own.
#[derive(Clone, Copy)]
struct Part {
    /// What it is, as a message names it.
    what: &'static str,
    /// The argument Chromium starts its process with, whole.
    argument: &'static str,
    /// What the browser process says on the console, from the journal, when
    /// the part ended.
    ended: &'static str,
}

/// The graphics process, which composites every frame the browser shows.
const GRAPHICS: Part = Part {
    what: "the graphics process",
    argument: "--type=gpu-process",
    ended: "GPU process exited unexpectedly",
};

/// The network service, through which every request of the page goes.
const NETWORK: Part = Part {
    what: "the network service",
    argument: "--utility-sub-type=network.mojom.NetworkService",
    ended: "Network service crashed or was terminated",
};

/// The process of `part`: the one process of the browser's unit, read from
/// its control group, whose arguments hold the part's whole -- separated by
/// NULs as the kernel keeps them, or by spaces where Chromium wrote its
/// process title over them. A process that ended between the two reads is
/// passed over, its error unsaid.
fn process_of(kiosk: &OneProgram, part: Part) -> String {
    let uid = kiosk_uid(kiosk);
    let said = kiosk.as_root(&format!(
        "{{ for process in $(cat /sys/fs/cgroup/{}/cgroup.procs); do \
         printf ' %s ' \"$(tr '\\0' ' ' < /proc/$process/cmdline)\" | grep -qF -- ' {} ' \
         && echo \"$process\"; done; }} 2>/dev/null; true",
        program_group(&uid),
        part.argument
    ));
    let processes: Vec<&str> = said.lines().collect();
    match processes[..] {
        [process] => process.to_owned(),
        _ => panic!(
            "{} is not one process of the browser's unit: {processes:?}",
            part.what
        ),
    }
}

/// `part` ended by `SIGKILL`; Chromium says so on the console within
/// [`Timeout::Start`], and the page then answers a key -- its answer
/// presented and its name fetched from its server -- within as long, how
/// soon said for the record; and a process of the part runs again.
fn the_page_answers_after(page: &PageKiosk, part: Part) {
    let kiosk = &page.kiosk;
    let ended = process_of(kiosk, part);
    let said_before = lines_said(&kiosk.machine);
    kiosk.as_root(&format!("kill -KILL {ended}"));
    let said = kiosk.machine.waiting_for(
        &format!("the browser's word that {} ended", part.what),
        Timeout::Start.duration(),
        |said| {
            plain(said)
                .lines()
                .skip(said_before)
                .any(|line| line.contains(part.ended))
        },
    );
    let word = plain(&said)
        .lines()
        .skip(said_before)
        .find(|line| line.contains(part.ended))
        .map_or_else(String::new, str::to_owned);
    let since = Since::now(&page.served);
    pressed(kiosk, &["r"]);
    let took = painted(
        page,
        &since,
        ANSWERED,
        &format!("the page's answer after {} ended", part.what),
        Timeout::Start.duration(),
    );
    let again = process_of(kiosk, part);
    println!(
        "{} {ended} ended ({word}); the page answered a key in {took:?}, {} running again \
         as {again}",
        part.what, part.what
    );
}

/// The graphics process ended: the browser starts it again, and the page's
/// next state is drawn -- the screen changes colour, which only a frame
/// composited after the end can show.
pub(crate) fn the_page_is_drawn_again_after_its_graphics_process_ended(page: &PageKiosk) {
    the_page_answers_after(page, GRAPHICS);
}

/// The network service ended: the browser starts it again, and the page's
/// request to its server is answered through the new one.
pub(crate) fn the_page_reaches_its_server_again_after_its_network_service_ended(page: &PageKiosk) {
    the_page_answers_after(page, NETWORK);
}
