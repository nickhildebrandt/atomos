// SPDX-License-Identifier: Apache-2.0

//! The apps' inhibitions held by the session, and the session's end
//! (decision 0209, roadmap M22.94), on a desktop machine as its person
//! finds it.
//!
//! What holds (rule R23.15): an app's inhibition, asked through the kit
//! as GTK asks it, is held by the session in the app's name for exactly as
//! long as the app holds it, and holds the session's end off; the end of the graphical
//! session ends that session alone (the coordinator's ruling of 2026-12-23
//! on archreview-r31 R31-8). Oracle: the session manager's own answers as
//! GNOME Shell reads them (`IsInhibited`, `GetInhibitors`, each
//! inhibitor's `GetAppId`) and logind's sessions, read over SSH; and the
//! Text Editor's own rule (upstream's `editor_window_update_inhibit`),
//! which holds the session's end off while a page is modified.
//!
//! logind's half: each inhibition held there as a `block` inhibitor, read
//! in `ListInhibitors`. logind asks polkit before it hands a process other
//! than root an inhibitor, and atomos's own authority answers it (roadmap
//! M4.125): the session manager, a unit in the person's account slice,
//! stands in the active session and holds its inhibitors (the coordinator,
//! 2026-12-27). The compositor's `delay` of sleep is not claimed: no program
//! takes it on this base (`Logind::inhibit_sleep` has no caller yet).

use std::path::Path;
use std::time::Instant;

use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::desktop::{
    as_ada, as_ada_until, every_app_stopped, settled, the_session_s_apps_run, whole_lines,
};
use super::pooled::as_root;

/// The Text Editor's identifier: its name on the bus and at logind.
const EDITOR: &str = "de.ts13.atomos.TextEditor";

/// logind's list of inhibitors, as ada asks it: printed where a claim
/// fails.
const LISTED: &str = "busctl --system call org.freedesktop.login1 /org/freedesktop/login1 \
                      org.freedesktop.login1.Manager ListInhibitors";

/// A call of the session manager's, as ada makes it.
fn manager(call: &str) -> String {
    format!(
        "busctl --user call org.gnome.SessionManager /org/gnome/SessionManager \
         org.gnome.SessionManager {call}"
    )
}

/// Whether the session holds its end off, as the shell asks it.
fn end_held(port: u16, key: &Path) -> bool {
    as_ada(
        port,
        key,
        &manager("IsInhibited u 1"),
        "whether the session's end is held off",
    )
    .trim()
        == "b true"
}

/// The apps the session holds inhibitions of, as the shell's dialog reads
/// them: each inhibitor's `GetAppId`.
fn holders(port: u16, key: &Path) -> String {
    as_ada(
        port,
        key,
        &format!(
            "for inhibitor in $({} | cut -d' ' -f3- | tr -d '\"'); do \
             busctl --user call org.gnome.SessionManager \"$inhibitor\" \
             org.gnome.SessionManager.Inhibitor GetAppId; done",
            manager("GetInhibitors")
        ),
        "the inhibitors' apps",
    )
}

/// The session manager's `Logout` in `mode`, as the shell's menu asks it.
fn logout(mode: u32) -> String {
    manager(&format!("Logout u {mode}"))
}

/// The id of ada's graphical session at logind.
fn graphical_session(port: u16, key: &Path) -> String {
    as_ada(
        port,
        key,
        "loginctl show-user ada -p Display --value",
        "ada's graphical session",
    )
    .trim()
    .to_owned()
}

/// The session manager's journal this boot, read by root: it runs as ada,
/// but its lines are the system journal's, which ada may not read.
const MANAGER_SAID: &str =
    "journalctl -b -q --no-pager -o cat _SYSTEMD_UNIT=atomos-session-manager.service";

/// What the session manager and the Text Editor said this boot, and what
/// logind holds: read back where a claim fails, and printed where it holds.
fn said_by_both(port: u16, key: &Path, root: &Path) -> String {
    let manager = as_root(port, root, MANAGER_SAID);
    // The person's own units' lines are the system journal's too.
    let editor = as_root(
        port,
        root,
        &format!(
            "journalctl -b -q --no-pager -o short-monotonic \
             _SYSTEMD_USER_UNIT=app-{EDITOR}.service | tail -n 40"
        ),
    );
    let listed = as_ada(port, key, LISTED, "logind's inhibitors");
    format!("{manager}\n{editor}\n{listed}")
}

/// ada's user id.
fn uid(port: u16, key: &Path) -> String {
    as_ada(port, key, "id -u", "ada's user id")
        .trim()
        .to_owned()
}

/// The session manager is ada's, a unit of the system manager in her
/// account's slice, holding `org.gnome.SessionManager` on her bus; an
/// inhibition asked as GTK asks it is held, and let go with the connection
/// that asked.
pub(crate) fn the_session_manager_serves(machine: &Machine, port: u16, key: &Path, root: &Path) {
    the_session_s_apps_run(machine, port, key);
    let uid = uid(port, key);
    let owner = as_ada(
        port,
        key,
        "busctl --user status org.gnome.SessionManager",
        "the owner of the session manager's name",
    );
    for line in [
        "Unit=atomos-session-manager.service".to_owned(),
        format!("Slice=user-{uid}.slice"),
        format!("UID={uid}"),
    ] {
        assert!(
            owner.lines().any(|said| said == line.as_str()),
            "{line} not in:\n{owner}"
        );
    }
    // busctl's connection ends with its call, and with it the inhibition.
    let cookie = as_ada(
        port,
        key,
        &manager("Inhibit susu busctl 0 'asked by hand' 4"),
        "an inhibition asked by hand",
    );
    let cookie = cookie
        .trim()
        .strip_prefix("u ")
        .unwrap_or_else(|| panic!("a cookie: {cookie}"))
        .to_owned();
    let held = format!("inhibition {cookie} of busctl (0x4, \"asked by hand\"): held");
    let let_go = format!("inhibition {cookie} of busctl let go");
    // Waited for on the console, where the journal forwards each line as
    // it takes it (`systemd.journald.forward_to_console`).
    // Either end an answer: one without them is said with the manager's
    // own lines.
    let held_and_let_go = machine
        .try_waiting_for(Timeout::Answer.duration(), |said| {
            let said = plain(said);
            said.contains(&held) && said.contains(&let_go)
        })
        .is_ok();
    assert!(
        held_and_let_go,
        "the inhibition asked by hand was not held and let go:\n{}",
        as_root(port, root, MANAGER_SAID)
    );
}

/// A page modified in the Text Editor holds the session's end off, in the
/// editor's name; a logout asked while it does is refused, as no shell is
/// there to ask ada (the shell's dialog is not laid yet), and the session
/// goes on; saved, the editor lets go and the session's end is free.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn unsaved_work_holds_the_end(machine: &Machine, port: u16, key: &Path, root: &Path) {
    every_app_stopped(machine, port, key);
    as_ada(
        port,
        key,
        "mkdir -p ~/Held && printf 'Held\\n' > ~/Held/note.txt",
        "the note could not be written",
    );
    as_ada(
        port,
        key,
        &format!(
            "busctl --user --timeout={} call {EDITOR} {} org.freedesktop.Application Open \
             'asa{{sv}}' 1 file:///home/ada/Held/note.txt 0",
            Timeout::Start.duration().as_secs(),
            atomos_activation::object_path(EDITOR)
        ),
        "the Text Editor was not asked to open the note",
    );
    let _ = settled(machine, "the note shown");
    let session = graphical_session(port, key);
    // A key typed until the editor holds the end off: a window takes the
    // keyboard a moment after it draws, and a key pressed before is lost.
    // Each key waited on, on the console, for a new line of the session
    // manager's that it holds an inhibition of the editor's -- one more
    // than before the first key -- pressed again where none came in an
    // answer's time, until the start's.
    let holding = format!("of {EDITOR} (");
    let holds = |said: &str| {
        whole_lines(said)
            .lines()
            .filter(|line| line.contains(&holding) && line.contains("): held"))
            .count()
    };
    let before = holds(&machine.said());
    let held = |said: &str| holds(said) > before;
    let deadline = Instant::now() + Timeout::Start.duration();
    loop {
        machine
            .press(&["x"])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // No hold in an answer's time is an answer too: the key again.
        if machine
            .try_waiting_for(Timeout::Answer.duration(), held)
            .is_ok()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the modified page holds nothing:\n{}",
            said_by_both(port, key, root)
        );
    }
    assert!(end_held(port, key), "the session's end is not held off");
    let both = said_by_both(port, key, root);
    println!("{both}");
    // logind holds it too, a `block` of shutdown in the editor's name:
    // atomos's authority let the session manager hold it (the coordinator,
    // 2026-12-27).
    assert!(
        whole_lines(&machine.said())
            .lines()
            .any(|line| line.contains(&holding) && line.contains("): held at logind as shutdown")),
        "the session manager holds no inhibitor at logind:\n{}",
        said_by_both(port, key, root)
    );
    // Its `ListInhibitors`, as she read it in `both`.
    assert!(
        both.contains(&format!("\"shutdown\" \"{EDITOR}\"")) && both.contains("\"block\""),
        "logind holds no block of shutdown for {EDITOR}: {both}"
    );
    let holders = holders(port, key);
    assert!(
        holders
            .lines()
            .any(|said| said.trim() == format!("s \"{EDITOR}\"")),
        "not held in the editor's name: {holders}"
    );
    // The logout is refused, and the session, the editor and its hold go on.
    let (ended, said) = super::login::logged_in(port, key, &logout(1));
    assert!(!ended, "a logout with work held was not refused: {said}");
    // Refused because ada could not be asked: no shell is there yet, or one
    // that does not ask.
    assert!(
        said.contains("ask the person"),
        "refused for another reason: {said}"
    );
    assert_eq!(graphical_session(port, key), session);
    // Saved, the page holds nothing.
    machine
        .press_together(&["ctrl", "s"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    as_ada_until(
        port,
        key,
        &manager("IsInhibited u 1"),
        "the saved page still holds the end",
        |said| said.trim() == "b false",
    );
    as_ada(
        port,
        key,
        &format!("systemctl --user stop app-{EDITOR}.service"),
        "the Text Editor could not be stopped",
    );
}

/// A logout with nothing held ends ada's graphical session alone: a
/// program she left running from an SSH login runs on, and the session's
/// unit opens her a new one.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn a_logout_ends_the_graphical_session_alone(port: u16, key: &Path) {
    let session = graphical_session(port, key);
    let detached = as_ada(
        port,
        key,
        "setsid sleep 900 >/dev/null 2>&1 < /dev/null & echo $!",
        "a program left running",
    );
    let detached = detached.trim().to_owned();
    // gnome-session's `no confirmation` mode: with nothing held it asks
    // nobody, whether a shell is there or not.
    as_ada(port, key, &logout(1), "the logout was refused");
    let renewed = as_ada_until(
        port,
        key,
        "loginctl show-user ada -p Display --value",
        "no new graphical session after the logout",
        |said| {
            let said = said.trim();
            !said.is_empty() && said != session
        },
    );
    println!(
        "the graphical session {session} ended, {} opened",
        renewed.trim()
    );
    as_ada_until(
        port,
        key,
        &format!("loginctl show-session {session} -p State --value 2>&1 || true"),
        "the ended session is still open",
        |state| state.trim() != "active" && state.trim() != "online",
    );
    as_ada(
        port,
        key,
        &format!("kill -0 {detached}"),
        "the program left running from SSH did not survive the logout",
    );
}
