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
//! logind's half -- each inhibition held there as a `block` inhibitor,
//! read in `ListInhibitors` -- is not claimed yet: logind asks polkit
//! before it hands a process other than root a `block` inhibitor, and no
//! image has polkit's daemon until atomos's own polkit is built (the
//! owner, 2026-12-22, D-20261222-2233), so logind refuses each one, which
//! the session manager says in the journal.

use std::io::BufRead as _;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use atomos_journal::message::Message;
use atomos_journal::message::session_manager::{
    SESSION_INHIBITION_HELD, SESSION_INHIBITION_RELEASED,
};
use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::desktop::{as_ada, as_ada_until, every_app_stopped, settled, the_session_s_apps_run};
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

/// The session manager's unit: it runs as ada, but its entries are the
/// system journal's, which ada may not read, so root reads them.
const MANAGER: &str = "atomos-session-manager.service";

/// The session manager's journal this boot, read by root.
const MANAGER_SAID: &str =
    "journalctl -b -q --no-pager -o cat _SYSTEMD_UNIT=atomos-session-manager.service";

/// The texts of the session manager's entries of `message` this boot,
/// found by its `MESSAGE_ID`, never by their prose (decision 0256).
fn manager_entries(port: u16, root: &Path, message: &Message) -> Vec<String> {
    as_root(
        port,
        root,
        &format!(
            "journalctl -b -q --no-pager -o cat _SYSTEMD_UNIT={MANAGER} MESSAGE_ID={}",
            message.id()
        ),
    )
    .lines()
    .map(str::to_owned)
    .collect()
}

/// Whether the texts of the session manager's entries of `message` this
/// boot, found as [`manager_entries`] finds them, come to hold `done`
/// within `within`: the journal followed over one login from the boot's
/// first such entry, each text read as journald writes it, and the follow
/// ended by the machine's own `timeout` at `within` should they not.
fn manager_said(
    port: u16,
    root: &Path,
    message: &Message,
    within: Duration,
    done: impl Fn(&[String]) -> bool,
) -> bool {
    let mut follow = super::login::ssh_as(
        "root",
        port,
        root,
        &format!(
            "timeout {} journalctl -b -q --no-pager --lines=all --follow -o cat \
             _SYSTEMD_UNIT={MANAGER} MESSAGE_ID={}",
            within.as_secs().max(1),
            message.id()
        ),
    )
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()
    .expect("ssh runs; the effect stage checks that it is installed");
    let said = follow.stdout.take().expect("its output");
    let mut texts = Vec::new();
    let held = std::io::BufReader::new(said)
        .lines()
        .map_while(Result::ok)
        .any(|text| {
            texts.push(text);
            done(&texts)
        });
    let _killed = follow.kill();
    let _ = follow.wait();
    held
}

/// How many of `texts`, the session manager's entries of
/// [`SESSION_INHIBITION_HELD`], hold an inhibition of `app`'s.
fn held_for(texts: &[String], app: &str) -> usize {
    let holding = format!(" of {app} (");
    texts.iter().filter(|text| text.contains(&holding)).count()
}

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
    // Its entries found by their messages, and by the cookie and the
    // holder they name: one without them is said with the manager's own
    // lines.
    let named = format!("inhibition {cookie} of busctl ");
    let said = |message: &Message| {
        manager_said(port, root, message, Timeout::Answer.duration(), |texts| {
            texts.iter().any(|text| text.starts_with(&named))
        })
    };
    assert!(
        said(&SESSION_INHIBITION_HELD) && said(&SESSION_INHIBITION_RELEASED),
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
    // Each key waited on, in the session manager's journal, for a new
    // entry that it holds an inhibition of the editor's -- one more than
    // before the first key -- pressed again where none came in an answer's
    // time, until the start's.
    let before = held_for(
        &manager_entries(port, root, &SESSION_INHIBITION_HELD),
        EDITOR,
    );
    let deadline = Instant::now() + Timeout::Start.duration();
    loop {
        machine
            .press(&["x"])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // No hold in an answer's time is an answer too: the key again.
        if manager_said(
            port,
            root,
            &SESSION_INHIBITION_HELD,
            Timeout::Answer.duration(),
            |texts| held_for(texts, EDITOR) > before,
        ) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the modified page holds nothing:\n{}",
            said_by_both(port, key, root)
        );
    }
    assert!(end_held(port, key), "the session's end is not held off");
    println!("{}", said_by_both(port, key, root));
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
