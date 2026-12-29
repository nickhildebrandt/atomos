// SPDX-License-Identifier: Apache-2.0

//! The Console on a desktop machine: a folder opened in it from Files's
//! context menu, by the action the Console declares (decision 0329), and
//! the person's shell its host service starts there, a command typed into
//! its window running in it (roadmap M22.411).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::Instant;

use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::desktop::{
    LAUNCHER_WAITS, as_ada, as_ada_until, every_app_stopped, held_to_reference, settled,
};
use super::desktop_apps::{owned_from_its_unit, ran_in_its_unit};
use super::typed::Typed;

/// An action an app offers on files, chosen in Files's context menu
/// (decision 0329): with Files and the Console closed, Files is asked by
/// its own name to show a folder that holds a folder alone, and started by
/// the bus; in its window the folder is selected, `Ctrl+A`, and its context
/// menu opened, `Shift+F10`, which offers the Console's "Open in Console"
/// from the Console's installed desktop entry -- the menu held to its
/// reference picture -- and the action chosen with the keys, `Down` and
/// `Return`, as a person chooses it. Files hands the folder to the
/// Console's own action; the bus starts the Console by its own unit, which
/// owns its name -- without the loader's variable set in `ada`'s service
/// manager's environment -- within the 25 s a launcher waits. And the
/// Console's shell runs there (roadmap M22.411): the bus starts the
/// Console's host service by its own unit, which owns the host's name
/// without the loader's variable; the host starts ada's shell in the
/// folder as a terminal's unit of its own; and a command typed into the
/// Console's window, `mkdir shell`, makes its folder there: a Console that
/// says its shell failed to start starts no terminal's unit and makes no
/// folder. The keys typed reach the Console's client first, as the
/// compositor counts them, read by root with `root`'s key (roadmap M0.622):
/// where they do not, the red says how far they came.
pub(crate) fn a_folder_s_action_opens_it_in_the_console(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    const CONSOLE: &str = "de.ts13.atomos.Console";
    const FILES: &str = "de.ts13.atomos.Files";
    const HOST: &str = "de.ts13.atomos.ConsoleHost";
    let console = format!("app-{CONSOLE}.service");
    let files = format!("app-{FILES}.service");
    let host = format!("{}.service", atomos_programs::CONSOLE_HOST.name);
    every_app_stopped(machine, port, key);
    as_ada(
        port,
        key,
        "mkdir -p ~/Acted/inside && \
         systemctl --user set-environment LD_PRELOAD=/nonexistent/preloaded.so",
        "the folder could not be made",
    );
    as_ada(
        port,
        key,
        &format!(
            "busctl --user --timeout={} call {FILES} {} org.freedesktop.Application Open \
             'asa{{sv}}' 1 file:///home/ada/Acted 0",
            Timeout::Start.duration().as_secs(),
            atomos_activation::object_path(FILES)
        ),
        "Files was not asked to show the folder",
    );
    held_to_reference(machine, "files-acted-folder", &[]);
    held_to_reference(machine, "files-acted-selected", &["ctrl", "a"]);
    machine
        .press_together(&["shift", "f10"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    held_to_reference(machine, "files-actions-menu", &[]);
    let asked = Instant::now();
    // Open in Console, the fourth entry: past Open, Open in New Tab and
    // Open in New Window, which a folder selected shows.
    for step in [["down"], ["down"], ["down"], ["ret"]] {
        machine
            .press_together(&step)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    as_ada_until(
        port,
        key,
        &format!("systemctl --user is-active {console} || true"),
        "Files started no Console",
        |state| state.trim() == "active",
    );
    let answered = asked.elapsed();
    println!(
        "Files opened the folder in the Console in {:.1} s, the bus starting it",
        answered.as_secs_f64()
    );
    assert!(
        answered < LAUNCHER_WAITS,
        "Files would have given up on the Console"
    );
    ran_in_its_unit(port, key, CONSOLE, &console);
    the_console_s_shell_runs_in_the_folder(machine, (port, key, root), (HOST, &host));
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user unset-environment LD_PRELOAD && \
             systemctl --user stop {console} {files}"
        ),
        "the apps could not be stopped",
    );
    let _ = settled(machine, "the apps gone");
}

/// The Console's shell, opened in `~/Acted/inside` (roadmap M22.411): the
/// host service's name `host` owned from its own unit `unit`, without the
/// loader's variable the step set in the service manager's environment; a
/// terminal's unit of the host's in `app.slice` running ada's shell in the
/// folder; and, once the screen is still, `mkdir shell` typed into the
/// folder's window -- every key handed on to the client with the
/// keyboard's focus or to the input method that holds the keyboard as the
/// compositor counts them, read by root with `root`'s key, or
/// the red says how far they came --, making its folder there; and the
/// Settings, started in the shell's environment, finding their schema and
/// listing their pages.
///
/// Started by the bus as a service (`--gapplication-service`, decision
/// 0239), the Console shows only the folder's window, from the `Open` the
/// bus hands it, and that window takes the keyboard. Keys that reach a shell
/// in her home instead make `~/shell`, which the step names when it fails.
fn the_console_s_shell_runs_in_the_folder(
    machine: &Machine,
    (port, key, root): (u16, &Path, &Path),
    (host, unit): (&str, &str),
) {
    const FOLDER: &str = "/home/ada/Acted/inside";
    // Each terminal's unit the host started, a line each: its name, its
    // shell's working directory and its slice.
    let shells = as_ada_until(
        port,
        key,
        &format!(
            "for shell in $(systemctl --user list-units --plain --no-legend --state=active \
             '{}*' | cut -d' ' -f1); do echo \"$shell \
             $(readlink /proc/$(systemctl --user show -P MainPID $shell)/cwd) \
             $(systemctl --user show -P Slice $shell)\"; done",
            atomos_peer::unit::TERMINAL_PREFIX
        ),
        "the Console's host started no shell in the folder",
        |listed| {
            listed
                .lines()
                .any(|line| line.ends_with(&format!(" {FOLDER} app.slice")))
        },
    );
    let shell = shells
        .lines()
        .find(|line| line.ends_with(&format!(" {FOLDER} app.slice")))
        .and_then(|line| line.split_whitespace().next())
        .unwrap_or_default();
    assert!(
        atomos_peer::unit::is_terminal(shell),
        "{shell:?} is no terminal's unit:\n{shells}"
    );
    owned_from_its_unit(port, key, host, unit);
    // Typed once the screen is still: a window takes the keyboard a moment
    // after it draws, and a key pressed before is lost. Letters the
    // layouts the machine may have agree on.
    let _ = settled(machine, "the Console's shell");
    let typed = Typed::pressed(
        machine,
        (port, root),
        &[
            "m", "k", "d", "i", "r", "spc", "s", "h", "e", "l", "l", "ret",
        ],
    );
    // Every key on its way to a client, or the red says where they stayed:
    // QEMU, the compositor, or nobody with the focus.
    if let Err(why) = typed.handed_on(machine, (port, root), Timeout::Answer.duration()) {
        panic!(
            "the keys typed into the Console did not all reach the client with the keyboard's \
             focus: {why}:\n{shells}"
        );
    }
    // Where the command made its folder: in the folder, or in her home,
    // where the keys went to the home's window; nowhere where the client
    // with the focus dropped them.
    let made = as_ada_until(
        port,
        key,
        &format!(
            "test -d {FOLDER}/shell && echo folder; test -d /home/ada/shell && echo home; true"
        ),
        &format!(
            "the command typed into the Console made no folder, in the folder or in her \
             home, though the compositor handed every key on to the client with the keyboard's \
             focus or to the input method that holds the keyboard: no window's shell read the keys:\n{shells}"
        ),
        |said| !said.trim().is_empty(),
    );
    assert_eq!(
        made.trim(),
        "folder",
        "the command typed into the Console ran in her home's window, not the folder's: the \
         keys went to a window other than the one shown last:\n{shells}"
    );
    println!("typed into the Console, its shell {shell}: made in the folder");
    // An app started from the Console's shell finds its settings: the
    // shell's environment, the person's service manager's, names the
    // desktop's schemas, and the Settings started in exactly that
    // environment open theirs and list their pages.
    let listed = as_ada(
        port,
        key,
        &format!(
            "xargs -0 -a /proc/$(systemctl --user show -P MainPID {shell})/environ sh -c \
             'exec env -i \"$@\" atomos-system-settings --list' sh"
        ),
        "the Settings, started in the environment of the Console's shell, did not list their \
         pages",
    );
    assert!(
        listed.lines().any(|line| line.trim() == "power"),
        "the Settings started from the Console's shell listed no Power page:\n{listed}"
    );
}
