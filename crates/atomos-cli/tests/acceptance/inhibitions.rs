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

use std::io::BufRead as _;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use atomos_journal::message::session_manager::{
    SESSION_INHIBITION_HELD, SESSION_INHIBITION_RELEASED,
};
use atomos_testkit::qemu::Machine;
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;

use super::desktop::{as_ada, as_ada_until, every_app_stopped, settled};
use super::desktop_apps::{focused_by_the_person, no_app_ran_since_login};
use super::entries;
use super::login::{Anew, logged_in_anew};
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
/// found by their identity ([`entries`]), never by their prose (decision
/// 0256).
fn manager_entries(port: u16, root: &Path, message: &atomos_catalogue::Entry) -> Vec<String> {
    let asked = entries::command(&format!("-b _SYSTEMD_UNIT={MANAGER}"), &[]);
    entries::texts(&as_root(port, root, &asked), &[message])
}

/// Whether the texts of the session manager's entries of `message` this
/// boot, found as [`manager_entries`] finds them, come to hold `done`
/// within `within`: the journal followed over one login from the boot's
/// first such entry, each text read as journald writes it, and the follow
/// ended by the machine's own `timeout` at `within` should they not.
fn manager_said(
    port: u16,
    root: &Path,
    message: &atomos_catalogue::Entry,
    within: Duration,
    done: impl Fn(&[String]) -> bool,
) -> bool {
    let mut follow = super::login::ssh_as(
        "root",
        port,
        root,
        &format!(
            "timeout {} {}",
            within.as_secs().max(1),
            entries::command(
                &format!("-b --lines=all --follow _SYSTEMD_UNIT={MANAGER}"),
                &[]
            )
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
        .filter_map(|line| entries::Said::of_line(&line))
        .filter(|said| said.is(message))
        .any(|said| {
            texts.push(said.text().to_owned());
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
fn uid(port: u16, key: &Path) -> u32 {
    let said = as_ada(port, key, "id -u", "ada's user id");
    said.trim()
        .parse()
        .unwrap_or_else(|_| panic!("ada's id is no number: {said}"))
}

/// The session manager is ada's, a unit of the system manager in her
/// session slice, `user-<uid>-session.slice` inside her account's slice
/// ([`atomos_peer::unit::session_group`]), holding `org.gnome.SessionManager`
/// on her bus; an inhibition asked as GTK asks it is held, and let go with
/// the connection that asked. Read once the image's claims are answered and
/// her session, logged in to, has run no app ([`no_app_ran_since_login`]):
/// the inhibitions are the session manager's alone until the Text Editor is
/// opened.
pub(crate) fn the_session_manager_serves(machine: &Machine, port: u16, key: &Path, root: &Path) {
    no_app_ran_since_login(machine, port, (key, root));
    let uid = uid(port, key);
    let owner = as_ada(
        port,
        key,
        "busctl --user status org.gnome.SessionManager",
        "the owner of the session manager's name",
    );
    for line in [
        format!("Unit={MANAGER}"),
        format!("Slice={}", atomos_peer::unit::session_slice(uid)),
        format!("CGroup={}", atomos_peer::unit::session_group(uid, MANAGER)),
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
    let said = |message: &atomos_catalogue::Entry| {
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
    // Shown without the focus, as a window an app shows of its own: the
    // person gives it, as the keys pressed to it ask.
    let _ = settled(machine, "the note shown");
    focused_by_the_person(machine, port, key, EDITOR);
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
    let both = said_by_both(port, key, root);
    println!("{both}");
    // logind holds it too, a `block` of shutdown in the editor's name:
    // atomos's authority let the session manager hold it (the coordinator,
    // 2026-12-27).
    let holding = format!(" of {EDITOR} (");
    assert!(
        manager_entries(port, root, &SESSION_INHIBITION_HELD)
            .iter()
            .any(|text| text.contains(&holding) && text.contains("): held at logind as shutdown")),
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

/// The shell's identifier: its name at the session manager.
const SHELL: &str = "de.ts13.atomos.DesktopShell";

/// The bar's system area, where the quick settings' indicators are, `[left,
/// top, right, bottom)` on the 1280x800 screen: right of the clock, wide
/// of the live items' first places.
const SYSTEM_STRIP: [usize; 4] = [1000, 0, 1280, super::desktop_shell::BAR_ROWS];

/// Whether the session holds `flag` off (gnome-session's `IsInhibited`),
/// as the shell asks it.
fn inhibited(port: u16, key: &Path, flag: u32) -> bool {
    as_ada(
        port,
        key,
        &manager(&format!("IsInhibited u {flag}")),
        "whether the session holds it off",
    )
    .trim()
        == "b true"
}

/// The part of the screen the quick settings and their focus ring are drawn
/// in, `[left, top, right, bottom)` on the 1280x800 screen: below the bar,
/// at its right end, with room for the menu's toggles.
const MENU_AREA: [usize; 4] = [800, 40, 1280, 400];

/// What the session manager says as it holds the shell's keeping awake.
const KEPT_AWAKE_HELD: &str = "(0xc, \"Keep awake turned on in the quick settings\"): held";

/// How many of `texts`, the session manager's entries of
/// [`SESSION_INHIBITION_HELD`], hold the shell's keeping awake.
fn kept_awake_held(texts: &[String]) -> usize {
    let held = format!("of {SHELL} {KEPT_AWAKE_HELD}");
    texts.iter().filter(|text| text.contains(&held)).count()
}

/// Space pressed on the focused keep-awake toggle, the session manager
/// having said `count` times that it holds the shell's keeping awake:
/// waited until it says so once more, its entries of
/// [`SESSION_INHIBITION_HELD`] followed by root as journald writes them
/// ([`manager_said`]).
fn kept_awake_by_space(machine: &Machine, port: u16, root: &Path, count: usize) {
    machine
        .press(&["spc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let on = manager_said(
        port,
        root,
        &SESSION_INHIBITION_HELD,
        Timeout::Answer.duration(),
        |texts| kept_awake_held(texts) > count,
    );
    assert!(
        on,
        "the toggle held nothing:\n{}",
        as_root(port, root, MANAGER_SAID)
    );
}

/// The pointer moved below the bar, where it hovers over nothing: a bar
/// compared with another is drawn without the pointer's hover.
fn pointer_away(machine: &Machine) {
    atomos_testkit::screen::point(
        &mut machine.monitor().expect("QMP"),
        (640, 700),
        super::desktop::SCREEN,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// That the session holds neither the screen's blanking nor the
/// machine's sleep off, waited for where it still does, `why` said where
/// it does not come.
fn nothing_kept_awake(port: u16, key: &Path, why: &str) {
    as_ada_until(port, key, &manager("IsInhibited u 8"), why, |said| {
        said.trim() == "b false"
    });
    assert!(!inhibited(port, key, 4), "{why}: sleep is still held off");
}

/// The keep-awake toggle of the quick settings (roadmap M12.41), turned on
/// and off by the keyboard alone, as ada would: Shift+Tab from the menu's
/// opening reaches its last control, the toggle -- its focus ring drawn
/// before a key presses it --, and Space presses it. While it is on the
/// session holds the shell's inhibition of the screen's blanking and the
/// machine's sleep (decision 0209's `KeptAwake`, IDLE and SUSPEND, 0xc) in
/// the shell's name, saying why, and the bar shows its cup; turned off, the
/// session lets it go and the cup is gone. Turned on again, the top bar's
/// unit restarted -- the shell's restart -- lets it go with the connection
/// that held it, and the new bar starts with it off. Turned on once more,
/// a logout is not held off by it, and the session opened anew holds
/// nothing and shows no cup. logind's half is read and printed, not
/// claimed: without polkit it refuses the session's `block` inhibitor
/// (D-20261222-2233).
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn keep_awake_is_held_while_it_is_on(
    machine: &Machine,
    port: u16,
    key: &Path,
    root: &Path,
) {
    use super::desktop_shell::{bar_drawn, differing_in};

    every_app_stopped(machine, port, key);
    pointer_away(machine);
    let desktop = bar_drawn(machine, "the desktop with its bar");
    assert!(
        !inhibited(port, key, 8) && !inhibited(port, key, 4),
        "something holds the session off before the toggle:\n{}",
        holders(port, key)
    );
    let open = kept_awake_by_keyboard(machine, port, root, &desktop);
    assert!(
        inhibited(port, key, 8),
        "the screen's blanking is not held off"
    );
    assert!(
        inhibited(port, key, 4),
        "the machine's sleep is not held off"
    );
    let holders = holders(port, key);
    assert!(
        holders
            .lines()
            .any(|said| said.trim() == format!("s \"{SHELL}\"")),
        "not held in the shell's name: {holders}"
    );
    let shown = super::desktop::first_screen_that(machine, "the cup in the bar", |now| {
        differing_in(&open, now, SYSTEM_STRIP).0 > 40
    });
    println!(
        "READ keep awake on: {} pixels of the system area changed; the session manager said:\n{}\nlogind holds:\n{}",
        differing_in(&open, &shown, SYSTEM_STRIP).0,
        as_root(port, root, MANAGER_SAID),
        as_ada(port, key, LISTED, "logind's inhibitors")
    );
    // Off: the focus still on the toggle.
    machine
        .press(&["spc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    nothing_kept_awake(port, key, "turned off, the session still holds it");
    let gone = super::desktop::first_screen_that(machine, "the cup gone from the bar", |now| {
        differing_in(&open, now, SYSTEM_STRIP).0 < 10
    });
    println!(
        "READ keep awake off: {} pixels of the system area differ from before",
        differing_in(&open, &gone, SYSTEM_STRIP).0
    );
    // On again, then the top bar's unit restarted: the shell's restart.
    let held = kept_awake_held(&manager_entries(port, root, &SESSION_INHIBITION_HELD));
    kept_awake_by_space(machine, port, root, held);
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let panel = super::desktop_shell::unit("panel");
    as_root(port, root, &format!("systemctl restart {panel}"));
    nothing_kept_awake(port, key, "the shell restarted, the session still holds it");
    // The click that opened the menu left the pointer over the system area.
    pointer_away(machine);
    let restarted =
        super::desktop::first_screen_that(machine, "the new bar without its cup", |now| {
            differing_in(&desktop, now, SYSTEM_STRIP).0 < 10
        });
    println!(
        "READ keep awake: the top bar restarted, {} pixels of its system area differ from the \
         first bar's; the session manager said:\n{}",
        differing_in(&desktop, &restarted, SYSTEM_STRIP).0,
        as_root(port, root, MANAGER_SAID)
    );
    kept_awake_until_the_logout(machine, (port, key, root), &desktop, &restarted);
}

/// The quick settings opened on `bar`, a screen with the bar drawn and the
/// menu closed, and the keep-awake toggle turned on by the keyboard alone:
/// Shift+Tab from the menu's opening reaches its last control, the toggle,
/// its focus ring drawn before Space presses it. The menu open, drawn
/// whole and still, before the toggle took the focus.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn kept_awake_by_keyboard(machine: &Machine, port: u16, root: &Path, bar: &Picture) -> Picture {
    use super::desktop_shell::{differing_in, quick_settings_opened};

    let _opening = quick_settings_opened(machine, bar);
    // The menu drawn whole and still: a frame of its opening is no focus
    // ring.
    let open = settled(machine, "the quick settings drawn whole");
    let before = kept_awake_held(&manager_entries(port, root, &SESSION_INHIBITION_HELD));
    machine
        .press_together(&["shift", "tab"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The focus ring drawn on the toggle: the key was taken.
    let focused = super::desktop::first_screen_that(machine, "the toggle focused", |now| {
        differing_in(&open, now, MENU_AREA).0 > 100
    });
    println!(
        "READ keep awake: {} pixels of the menu changed as the toggle took the focus",
        differing_in(&open, &focused, MENU_AREA).0
    );
    kept_awake_by_space(machine, port, root, before);
    open
}

/// Kept awake once more on the restarted bar, `restarted`, then ada logs
/// out: the keeping awake does not hold the session's end off -- decision
/// 0209's `KeptAwake` has no LOGOUT --, the logout ends the graphical
/// session with the shell that held it, and the session opened anew holds
/// nothing and shows no cup, its bar as the first one, `desktop`, was.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn kept_awake_until_the_logout(
    machine: &Machine,
    (port, key, root): (u16, &Path, &Path),
    desktop: &Picture,
    restarted: &Picture,
) {
    use super::desktop_shell::{bar_drawn, differing_in};

    let _open = kept_awake_by_keyboard(machine, port, root, restarted);
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        inhibited(port, key, 8) && inhibited(port, key, 4),
        "kept awake again, the session holds nothing off"
    );
    assert!(
        !end_held(port, key),
        "keeping awake holds the session's end off:\n{}",
        holders(port, key)
    );
    let session = graphical_session(port, key);
    as_ada(
        port,
        key,
        &logout(1),
        "the logout was refused while kept awake",
    );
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
    nothing_kept_awake(port, key, "logged out, the new session holds it");
    pointer_away(machine);
    let _bar = bar_drawn(machine, "the new session's bar");
    let anew = super::desktop::first_screen_that(
        machine,
        "the new session's bar without its cup",
        |now| differing_in(desktop, now, SYSTEM_STRIP).0 < 10,
    );
    println!(
        "READ keep awake: logged out of {session}, {} opened; {} pixels of its bar's system area \
         differ from the first bar's; the session manager said:\n{}",
        renewed.trim(),
        differing_in(desktop, &anew, SYSTEM_STRIP).0,
        as_root(port, root, MANAGER_SAID)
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
    // Left running by a login of its own, which has ended by the logout:
    // what of an SSH login outlives it is the subject.
    let (left, detached) = logged_in_anew(
        "ada",
        port,
        key,
        "setsid sleep 900 >/dev/null 2>&1 < /dev/null & echo $!",
        Anew::Session,
    );
    assert!(left, "a program left running: {detached}");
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
