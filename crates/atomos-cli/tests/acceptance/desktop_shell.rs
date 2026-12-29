// SPDX-License-Identifier: Apache-2.0

//! The shell on a booted desktop (roadmap M22.12, M22.13; decisions
//! D-20261222-2030, D-20261223-0720-3, D-20261223-0822): each of its
//! components a system unit of its own, run as the person in the person's
//! session slice, started by the system's service manager with the session
//! and granted its role by the compositor by that unit -- and by nothing a
//! process of the person's can take: the person's own process may not
//! join a component's group. Its top bar drawn, its quick settings opened
//! and closed from the bar, and its power menu showing what the session
//! manager answers the person (roadmap M22.377); a component killed started again at its wait, a
//! crash loop's waits growing and never given up, a component that fails at
//! once at every start started again at a bounded pace and back once it
//! runs, and a new session's starts counted afresh (the coordinator's ruling of 2026-12-23 22:15). A
//! setting she changes in her first session on a fresh account followed by
//! the bar, as the places of her home it reads are made hers before it;
//! and settings a link of hers hands the bar that are not hers not read.
//!
//! Everything read is printed under lines that start [`READ`], so that a
//! run is read back, not only judged.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md \u{a7}6b)"
)]

use std::cell::RefCell;
use std::io::BufRead as _;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use atomos_journal::message::Message;
use atomos_journal::message::compositor::{
    COMPOSITOR_DRAWING_DECIDED, COMPOSITOR_DRAWS_IN_SOFTWARE, COMPOSITOR_DRAWS_ON_THE_GPU,
    COMPOSITOR_OVERVIEW_LATE, COMPOSITOR_OVERVIEW_OPENED, COMPOSITOR_OVERVIEW_READY,
    COMPOSITOR_RENDER_NODE_RELEASED, COMPOSITOR_SHELL_PART_ENDED, COMPOSITOR_SHELL_PART_SERVED,
};
use atomos_journal::message::session_manager::SESSION_END_ALLOWANCE_UNKNOWN;
use atomos_journal::message::shell::{SHELL_POWER_MENU_ENTRIES, SHELL_SETTINGS_NOT_OWN};
use atomos_testkit::qemu::Machine;
use atomos_testkit::screen::{Button, Picture, Region};
use atomos_testkit::timeout::Timeout;

use super::compositor::{self, IDENTIFIER};
use super::desktop::SCREEN;
use super::entries;
use super::pooled::as_root;

/// The compositor's bound on a ping's answer: `atomos_compositor::desktop`'s
/// `ANSWER_BOUND_US`, Mutter's `check-alive-timeout`.
pub(crate) const ANSWER_BOUND: Duration = Duration::from_secs(5);

/// What starts every line that names a part of the readout.
pub(crate) const READ: &str = "READ shell";

/// The top bar's colour, `#000000`, as the shell's stylesheet draws it
/// (`atomos-shell`'s `data/style.css`, `.panel`, gnome-shell's
/// `_panel.scss`).
const BAR: [u8; 3] = [0, 0, 0];

/// The rows of the screen the bar takes at the least: `min-height: 2.2em`
/// at the Desktop's 11 pt Cantarell is some 30 pixels.
pub(crate) const BAR_ROWS: usize = 24;

/// Where the system area of the bar is on the 1280x800 screen, which opens
/// the quick settings: the right end of the bar, at its middle.
const SYSTEM_AREA: (u32, u32) = (1250, 12);

/// The first wait of a part's unit before it starts the part again
/// (`RestartSec=`), in seconds.
const FIRST_WAIT: f64 = 0.1;

/// The steps a part's unit's waits grow in to the longest
/// (`RestartSteps=`).
const STEPS: f64 = 6.0;

/// How much later than its wait a restart may be scheduled, in seconds:
/// systemd's timer for it is given no accuracy, which sd-event takes as
/// its default of 250 ms, to wake together with others; and the journal's
/// stamps on top.
const WAIT_SLACK: f64 = 0.3;

/// How many times a component is killed in a row for its unit's waits to
/// grow: seven, the last of which waits the longest, 5 s (100 ms growing in
/// six steps).
const LOOP: usize = 7;

/// The longest wait of a part's unit before it starts the part again
/// (`RestartMaxDelaySec=`), and what a start and its end take on top of
/// it on a loaded machine.
const LONGEST_WAIT: f64 = 5.0;

/// The margin a start of the shell takes beyond its unit's wait, in
/// seconds: GTK's start in software on a loaded build machine.
const START_MARGIN: f64 = 3.0;

/// The unit of the shell's part `part`.
pub(crate) fn unit(part: &str) -> String {
    atomos_peer::unit::session_part(atomos_programs::SHELL.name, part)
}

/// One property of a unit, as systemd says it.
fn property(port: u16, root: &Path, unit: &str, name: &str) -> String {
    as_root(
        port,
        root,
        &format!("systemctl show --property={name} --value {unit}"),
    )
    .trim()
    .to_owned()
}

/// Every component runs in its unit, as `ada`, directly in her session
/// slice -- and so in her account's, `user-<uid>.slice`, under her bound
/// (Q-229) --, started again whenever it ends by itself and never given up,
/// and upheld by the session's unit; the compositor served each its role,
/// twice (the private protocol's connection and GTK's); and a process of
/// hers may not join a component's group: the kernel refuses her the
/// write, as the group is root's.
pub(crate) fn the_parts_are_units_of_her_session(port: u16, (key, root): (&Path, &Path)) {
    let uid = as_root(port, root, "id -u ada").trim().to_owned();
    let uid: u32 = uid
        .parse()
        .unwrap_or_else(|_| panic!("ada's id is no number: {uid}"));
    let slice = atomos_peer::unit::session_slice(uid);
    let served = compositor::entries_of(
        &as_root(
            port,
            root,
            // By its process, as the logout's readout reads it: the session
            // logind opens for it is its scope's, not its unit's.
            &compositor::query_where(
                "-b _PID=$(systemctl show --property=MainPID --value atomos-desktop.service)",
            ),
        ),
        &[&COMPOSITOR_SHELL_PART_SERVED],
    );
    let upheld = property(port, root, "atomos-desktop.service", "Upholds");
    println!("{READ} the session's unit upholds: {upheld}");
    // What the session holds beside its parts, for the parts' share of it.
    let session = as_root(
        port,
        root,
        &format!(
            "systemctl show --property=MemoryCurrent,MemoryPeak atomos-desktop.service \
             user-{uid}.slice"
        ),
    );
    println!("{READ} the session's and her slice's memory:\n{session}");
    her_session_slice_is_held_as_her_account(port, root, uid, &slice);
    for part in atomos_programs::SHELL_PARTS {
        let unit = unit(part);
        assert!(
            upheld.split_whitespace().any(|held| held == unit),
            "{unit} is not upheld: {upheld}"
        );
        let shown = as_root(
            port,
            root,
            &format!(
                "systemctl show --property=ActiveState,User,ControlGroup,Slice,MainPID,Restart,\
                 StartLimitIntervalUSec,MemoryCurrent,MemoryPeak {unit}"
            ),
        );
        let parts_of = as_root(
            port,
            root,
            &format!(
                "grep -E '^(anon|file|kernel|shmem) ' \
                 /sys/fs/cgroup/user.slice/user-{uid}.slice/{slice}/{unit}/memory.stat"
            ),
        );
        println!("{READ} {unit}\n{shown}\nits memory, by kind:\n{parts_of}");
        for wanted in [
            "ActiveState=active".to_owned(),
            "User=ada".to_owned(),
            format!("Slice={slice}"),
            format!("ControlGroup=/user.slice/user-{uid}.slice/{slice}/{unit}"),
            "Restart=on-failure".to_owned(),
            "StartLimitIntervalUSec=0".to_owned(),
        ] {
            assert!(
                shown.lines().any(|line| line == wanted),
                "{wanted}: {shown}"
            );
        }
        // Its process now, whose two connections were each served so.
        let pid = property(port, root, &unit, "MainPID");
        let line =
            format!("the desktop shell's {part} is served, process {pid} of its unit {unit}");
        let lines: Vec<&str> = served
            .iter()
            .map(|entry| entry.text.as_str())
            .filter(|said| *said == line)
            .collect();
        println!("{READ} the compositor on {unit}\n{}", lines.join("\n"));
        assert!(
            lines.len() >= 2,
            "the compositor did not serve both connections of {unit} in its role"
        );
    }
    // No process of hers may reach into a part's memory to act as it
    // (Yama's mode 2, the hardening's): the grant by unit rests on it.
    let traced = as_root(port, root, "cat /proc/sys/kernel/yama/ptrace_scope");
    println!("{READ} Yama's ptrace scope: {}", traced.trim());
    assert_eq!(traced.trim(), "2");
    // The person's own process, asked to join the panel's group: refused by
    // the kernel, the group being root's.
    let group = format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/{slice}/{}/cgroup.procs",
        unit("panel")
    );
    let joined = super::desktop::as_ada(
        port,
        key,
        &format!("(echo $$ > {group}) 2>&1 || echo refused"),
        "her login could not ask to join the panel's group",
    );
    println!("{READ} her process asked to join the panel's group\n{joined}");
    assert!(
        joined.contains("Permission denied") && joined.trim_end().ends_with("refused"),
        "{joined}"
    );
    no_part_waits_for_a_service_the_image_lacks(port, root);
}

/// What GLib says of a D-Bus call that waited its whole deadline for an
/// answer (`G_IO_ERROR_TIMED_OUT`): the providers' second
/// (`atomos_shell_model::provided::DEADLINE_MILLISECONDS`), or GDBus's 25 s.
const WAITED_IN_VAIN: &str = "Timeout was reached";

/// Where the person's bus finds the owners it can start, each by its name.
const ACTIVATABLE: &str = "/usr/share/dbus-1/services";

/// A service the image does not carry -- the settings daemon, the
/// notification daemon, the network's half -- leaves the parts' controls
/// of it unavailable, and nothing waits for it (the brief's Do 2): the
/// parts ask their owners only by watching their names and by calls that
/// return as they are answered, so a name with no owner and no activation
/// is refused by the bus at once. Read here: which of those names the
/// person's bus could start, each part's calls the bus refused for want of
/// an owner, and every call of a part's that waited its deadline out --
/// each to an owner the image carries, one the bus can start: an app still
/// starting that answered late, never one the image lacks.
fn no_part_waits_for_a_service_the_image_lacks(port: u16, root: &Path) {
    let activatable = as_root(
        port,
        root,
        &format!(
            "ls {ACTIVATABLE} | grep -E 'SettingsDaemon|Notifications1|NetworkManager' || echo none"
        ),
    );
    println!("{READ} the owners of the quick settings the person's bus can start:\n{activatable}");
    for part in atomos_programs::SHELL_PARTS {
        let unit = unit(part);
        let journal = format!("journalctl --no-pager --quiet -b -o cat -u {unit}");
        let refused = as_root(
            port,
            root,
            &format!("{journal} | grep -E 'ServiceUnknown|NameHasNoOwner'; true"),
        );
        let waited = as_root(
            port,
            root,
            &format!("{journal} | grep '{WAITED_IN_VAIN}'; true"),
        );
        println!(
            "{READ} {unit}: its calls the bus refused for want of an owner:\n{refused}\nits calls \
             that waited their deadline out:\n{waited}"
        );
        for line in waited.lines() {
            let owner = owner_waited_for(line)
                .unwrap_or_else(|| panic!("{unit} waited for an owner it does not name: {line}"));
            assert!(
                carried(port, root, owner),
                "{unit} waited for {owner}, which the image does not carry: {line}"
            );
        }
    }
    // The breaker: a deadline run out on the settings daemon, which the
    // image does not carry, is judged one the check refuses.
    let absent = "de.ts13.atomos.SettingsDaemon";
    let line =
        format!("the brightness could not be read: {absent} did not answer: {WAITED_IN_VAIN}");
    assert_eq!(owner_waited_for(&line), Some(absent));
    assert!(
        !carried(port, root, absent),
        "the breaker's owner is one the image carries: {absent}"
    );
}

/// The bus name a part's line of a call that ran out its deadline names:
/// its first word of three dotted parts or more, made of a name's letters
/// alone.
fn owner_waited_for(line: &str) -> Option<&str> {
    line.split_whitespace().find(|word| {
        word.matches('.').count() >= 2
            && word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
    })
}

/// Whether the image carries `owner`: the person's bus can start it, by
/// its file in [`ACTIVATABLE`].
fn carried(port: u16, root: &Path, owner: &str) -> bool {
    let file = format!("{ACTIVATABLE}/{owner}.service");
    as_root(port, root, &format!("ls {file} 2>&1; true")).trim() == file
}

/// Her session slice, the parts', held as her account and within it: its
/// bounds the kernel's own are her slice's -- not an account's quarter,
/// which a drop-in over `user-.slice` reaches by the name's prefix.
fn her_session_slice_is_held_as_her_account(port: u16, root: &Path, uid: u32, slice: &str) {
    let account = format!("/sys/fs/cgroup/user.slice/user-{uid}.slice");
    let bounds = as_root(
        port,
        root,
        &format!(
            "for group in {account} {account}/{slice}; do \
             echo $(cat $group/memory.max $group/memory.swap.max $group/memory.low); done"
        ),
    );
    println!("{READ} her slice's and her session slice's max, swap max and low:\n{bounds}");
    // What systemd read for the session slice: the drop-ins it took, and
    // the files beside them.
    let read = as_root(
        port,
        root,
        &format!(
            "systemctl show --property=DropInPaths,MemoryMax,MemorySwapMax,MemoryLow {slice}; \
             ls -la /etc/systemd/system/{slice}.d /etc/systemd/system/user-.slice.d"
        ),
    );
    println!("{READ} what systemd read for her session slice:\n{read}");
    let bounds: Vec<&str> = bounds.lines().collect();
    assert!(
        bounds.len() == 2 && bounds[0] == bounds[1] && !bounds[0].starts_with("max "),
        "her session slice is not held as her account: {bounds:?}"
    );
}

/// The share of the top `rows` rows of `picture` in `colour`, give or take
/// `slack`.
fn top_share(picture: &Picture, rows: usize, colour: [u8; 3], slack: u8) -> f64 {
    let top = &picture.pixels[..picture.width * rows];
    let near = |pixel: &&[u8; 3]| {
        pixel
            .iter()
            .zip(colour)
            .all(|(have, want)| have.abs_diff(want) <= slack)
    };
    #[expect(
        clippy::cast_precision_loss,
        reason = "a share of some ten thousand pixels"
    )]
    let share = top.iter().filter(near).count() as f64 / top.len() as f64;
    share
}

/// The smallest rectangle, `[left, top, right, bottom]`, holding every
/// pixel in which `before` and `after` differ, and how many differ: what
/// moved between them, or nothing.
fn moving(before: &Picture, after: &Picture) -> Option<([usize; 4], usize)> {
    let mut found: Option<([usize; 4], usize)> = None;
    for (at, (one, other)) in before.pixels.iter().zip(&after.pixels).enumerate() {
        if one != other {
            let (x, y) = (at % before.width, at / before.width);
            let ([left, top, right, bottom], count) = found.unwrap_or(([x, y, x, y], 0));
            found = Some((
                [left.min(x), top.min(y), right.max(x), bottom.max(y)],
                count + 1,
            ));
        }
    }
    found
}

/// The part of the screen the quick settings cover once open, `[left,
/// top, right, bottom)`: inside the menu, which hangs from the right end of
/// the bar, 455 pixels wide and some 130 high on the 1280x800 screen with
/// its toggles. The apps' windows behind it move -- the System Monitor's
/// graphs redraw every second -- so the menu is judged here alone.
const MENU: [usize; 4] = [840, 50, 1270, 130];

/// How many pixels of `region` differ between `one` and `other`, give or
/// take `slack`, and how many it holds.
pub(crate) fn differing_in(
    one: &Picture,
    other: &Picture,
    [left, top, right, bottom]: [usize; 4],
) -> (usize, usize) {
    let mut differ = 0;
    for y in top..bottom {
        for x in left..right {
            let at = y * one.width + x;
            if one.pixels[at]
                .iter()
                .zip(other.pixels[at])
                .any(|(a, b)| a.abs_diff(b) > 2)
            {
                differ += 1;
            }
        }
    }
    (differ, (right - left) * (bottom - top))
}

/// The first screen with the bar drawn across the top and its clock in
/// it: a frame the bar committed whole, whatever the apps below it redraw.
/// Each screen looked at as [`super::desktop::first_screen_that`] looks;
/// within [`Timeout::Answer`].
pub(crate) fn bar_drawn(machine: &Machine, what: &str) -> Picture {
    let deadline = Instant::now() + Timeout::Answer.duration();
    super::desktop::first_screen_that(machine, what, |now| {
        assert!(Instant::now() < deadline, "{what}: the bar was not drawn");
        top_share(now, BAR_ROWS, BAR, 8) > 0.85 && clock_width(now) > 0
    })
}

/// The quick settings opened by a click on the system area of the bar on
/// `desktop`, a screen with the bar drawn and the menu closed: the first
/// screen on which the menu covers its part of the screen.
pub(crate) fn quick_settings_opened(machine: &Machine, desktop: &Picture) -> Picture {
    let mut qmp = machine.monitor().expect("QMP");
    atomos_testkit::screen::click(&mut qmp, SYSTEM_AREA, SCREEN, Button::Left, 1)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(qmp);
    // The menu covers its part of the screen: most of it differs.
    super::desktop::first_screen_that(machine, "the quick settings open", |now| {
        let (differ, all) = differing_in(desktop, now, MENU);
        differ * 2 > all
    })
}

/// The top bar is drawn across the top of the screen, and the quick
/// settings open from its system area, cover a part of the screen below
/// the bar, and close again by Escape, leaving the screen as it was.
pub(crate) fn the_bar_is_drawn_and_its_quick_settings_open_and_close(machine: &Machine) {
    let desktop = bar_drawn(machine, "the desktop with its bar");
    let bar = top_share(&desktop, BAR_ROWS, BAR, 8);
    println!("{READ} the bar's colour in the top {BAR_ROWS} rows: {bar:.4}");
    // The bar's text and icons are white on it: most of it is black.
    assert!(bar > 0.85, "no top bar is drawn: {bar:.4} of the top rows");
    let open = quick_settings_opened(machine, &desktop);
    let (covered, all) = differing_in(&desktop, &open, MENU);
    println!("{READ} the quick settings opened: {covered} of the menu's {all} pixels changed");
    #[expect(
        clippy::disallowed_methods,
        reason = "the menu's rest, the case's subject: what still moves on the screen a second after it opened is read after that span, and no event says that nothing moves"
    )]
    std::thread::sleep(Duration::from_secs(1));
    let later = machine
        .screen()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    println!(
        "{READ} what moves on the screen within a second, the quick settings open: {:?}",
        moving(&open, &later)
    );
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The pointer away from the bar, where it hovers over nothing.
    atomos_testkit::screen::point(&mut machine.monitor().expect("QMP"), (640, 700), SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // What was behind the menu is shown again: little of it differs.
    let closed = super::desktop::first_screen_that(machine, "the quick settings closed", |now| {
        let (differ, all) = differing_in(&desktop, now, MENU);
        differ * 20 < all
    });
    let (left_over, _) = differing_in(&desktop, &closed, MENU);
    let left = top_share(
        &bar_drawn(machine, "the bar, the quick settings closed"),
        BAR_ROWS,
        BAR,
        8,
    );
    println!(
        "{READ} the quick settings closed: {left_over} of the menu's {all} pixels differ from \
         before, the bar {left:.4}"
    );
    assert!(
        left > 0.85,
        "the bar went with the quick settings: {left:.4}"
    );
}

/// The session manager's questions whether the power menu's actions may be
/// taken: each with logind's question it asks in turn and the verb the
/// session manager says of it where logind did not answer
/// (`atomos_session_manager::logind::Action::calls`), and the entry's name
/// in the menu, as the panel's journal says it (the shell's
/// `QuickSettingsMenu::power_entries`).
const QUESTIONS: [(&str, &str, &str, &str); 3] = [
    ("CanSuspend", "CanSuspend", "suspend", "Suspend"),
    ("CanReboot", "CanReboot", "restart", "Restart\u{2026}"),
    (
        "CanShutdown",
        "CanPowerOff",
        "power off",
        "Power Off\u{2026}",
    ),
];

/// An entry whose question the session manager refused: greyed, and why
/// under its name, as the menu says it (the shell's `messages`).
const NOT_ALLOWED: &str = "greyed (Not allowed on this computer)";

/// An entry whose question failed otherwise.
const NOT_ANSWERED: &str = "greyed (The computer did not answer)";

/// What the session manager's entry of a question logind did not answer
/// ([`SESSION_END_ALLOWANCE_UNKNOWN`]) says, the action's verb after it.
const LOGIND_SILENT: &str = "logind did not say whether the machine may ";

/// The line of a `dbus-send --print-reply` reply that says its answer: its
/// value's, or its error's.
fn answer_line(reply: &str) -> &str {
    reply
        .lines()
        .map(str::trim)
        .find(|line| {
            ["uint32 ", "string ", "boolean ", "Error "]
                .iter()
                .any(|kind| line.starts_with(kind))
        })
        .unwrap_or_default()
}

/// What the session manager is to answer, as `dbus-send` prints it, where
/// logind answered it `logind`: logind's word as gnome-session main reads
/// it (`can_take_action` in `gsm-systemd.c`: yes 3; challenge and
/// inhibited 2; inhibitor-blocked and challenge-inhibitor-blocked 1; no,
/// na and any other 0), and logind's error passed on as it is.
fn passed_on(logind: &str) -> String {
    let line = answer_line(logind);
    match line
        .strip_prefix("string ")
        .map(|word| word.trim_matches('"'))
    {
        Some("yes") => "uint32 3".to_owned(),
        Some("challenge" | "inhibited") => "uint32 2".to_owned(),
        Some("inhibitor-blocked" | "challenge-inhibitor-blocked") => "uint32 1".to_owned(),
        Some(_) => "uint32 0".to_owned(),
        None => line.to_owned(),
    }
}

/// How the panel shows an entry whose question the session manager
/// answered `answer` (`dbus-send`'s reply), as gnome-session main's
/// `ActionAvailability` and the D-Bus Specification's errors say, and
/// whether the answer is the session manager's own word -- a number, or an
/// error of the method's --, which serves the session's end: the oracle,
/// held apart from the shell's code.
fn shown_for(answer: &str) -> (&'static str, bool) {
    let line = answer_line(answer);
    let word = line.split_whitespace().collect::<Vec<_>>();
    match word.as_slice() {
        ["uint32", "1" | "2" | "3"] => ("offered", true),
        ["uint32", _] => ("hidden", true),
        [
            "Error",
            "org.freedesktop.DBus.Error.UnknownMethod:"
            | "org.freedesktop.DBus.Error.UnknownInterface:"
            | "org.freedesktop.DBus.Error.UnknownObject:",
            ..,
        ]
        | ["boolean" | "string", ..] => ("hidden", false),
        ["Error", "org.freedesktop.DBus.Error.AccessDenied:", ..] => (NOT_ALLOWED, true),
        [
            "Error",
            "org.freedesktop.DBus.Error.ServiceUnknown:"
            | "org.freedesktop.DBus.Error.NameHasNoOwner:"
            | "org.freedesktop.DBus.Error.NoReply:"
            | "org.freedesktop.DBus.Error.Disconnected:"
            | "org.freedesktop.DBus.Error.Timeout:"
            | "org.freedesktop.DBus.Error.TimedOut:",
            ..,
        ] => ("unreached", false),
        _ => (NOT_ANSWERED, true),
    }
}

/// The power menu in her session shows what the session manager answers
/// her (roadmap M22.377), and the session manager answers what logind
/// answers it: each question asked by her as the panel asks it, on her
/// session bus, held to logind's answer to the same question asked by a
/// process of hers in the session manager's slice -- started by root, as
/// the session manager is started -- read as gnome-session main reads it;
/// where its answer is an error, the session manager's own journal saying
/// logind did not answer it, so that the error is known to be logind's
/// passed on, not the bus's or the session manager's own; and the panel's
/// journal saying what the menu's entries show, read of its widgets -- each
/// shown or not, sensitive or not, and the reason under its name: an
/// answer it could not give greyed, with why. The widgets, not the
/// screen's pixels: the claim does not open the power menu itself, whose
/// toggle has no place on the screen the claim could derive. A suspend she
/// asks herself, from her shell and not the panel, is refused by the
/// session manager with its own words, logind not asked. Read out beside
/// it: logind's answer to root, whether polkit's name has an owner, and the
/// system bus's own rejections, which a refusal by the bus's policy would
/// leave.
pub(crate) fn the_power_menu_shows_what_the_session_manager_answers_her(
    port: u16,
    (key, root): (&Path, &Path),
) {
    let slice = as_root(
        port,
        root,
        "systemctl show --property=Slice --value atomos-session-manager.service",
    );
    let slice = slice.trim();
    let mut shown = Vec::new();
    for (method, logind_method, verb, entry) in QUESTIONS {
        let answer = super::desktop::as_ada(
            port,
            key,
            &format!(
                "dbus-send --session --print-reply --dest=org.gnome.SessionManager \
                 /org/gnome/SessionManager org.gnome.SessionManager.{method} 2>&1; true"
            ),
            "the session manager asked",
        );
        let logind = as_root(
            port,
            root,
            &format!(
                "systemd-run --quiet --wait --pipe --uid=ada --slice={slice} \
                 dbus-send --system --print-reply --dest=org.freedesktop.login1 \
                 /org/freedesktop/login1 org.freedesktop.login1.Manager.{logind_method} \
                 2>&1; true"
            ),
        );
        println!(
            "{READ} the session manager's {method} for ada: {}",
            answer.trim()
        );
        println!(
            "{READ} logind's {logind_method} to ada in {slice}: {}",
            logind.trim()
        );
        assert_eq!(
            answer_line(&answer),
            passed_on(&logind),
            "the session manager's {method} is not logind's {logind_method} as gnome-session \
             reads it"
        );
        let how = shown_for(&answer);
        // Asked of a session manager the claim reached, a bus's word for
        // it would be the claim's failure, not an answer to judge.
        assert_ne!(
            how.0, "unreached",
            "the session manager was not reached: {answer}"
        );
        if let (Some(why), true) = (answer_line(&answer).strip_prefix("Error "), how.1) {
            silent_logind_said(port, root, verb, why);
        }
        shown.push((entry, how));
    }
    her_shell_s_suspend_is_refused(port, key);
    // A restart and a power off are shown only where the session manager
    // serves the session's end -- its CanShutdown its own word --, as Log
    // Out is offered.
    let session = shown.last().is_some_and(|(_, (_, served))| *served);
    let mut expected: Vec<String> = shown
        .iter()
        .map(|(entry, (how, _))| match *entry {
            "Suspend" => format!("{entry} {how}"),
            _ if session => format!("{entry} {how}"),
            _ => format!("{entry} hidden"),
        })
        .collect();
    expected.push(format!(
        "Log Out\u{2026} {}",
        if session { "offered" } else { "hidden" }
    ));
    let expected = format!("the power menu's entries: {}", expected.join(", "));
    println!("{READ} the panel is to say: {expected}");
    logind_s_side_read(port, root);
    // The panel says what the menu's entries show from their first state
    // on, and again at each change, in entries of
    // [`SHELL_POWER_MENU_ENTRIES`] found by their identity; the menu was
    // opened, which asks again. Its last word is what the entries show
    // now: an earlier entry of the same words would not tell a later
    // change.
    let entries = format!("MESSAGE_ID={}", SHELL_POWER_MENU_ENTRIES.id());
    let said = said_in_the_journal_of(
        port,
        root,
        (&entries, 0.0),
        &expected,
        Timeout::Answer.duration(),
    );
    println!("{READ} the panel said it at {said:.6}");
    let last = as_root(
        port,
        root,
        &format!("journalctl -b -q --no-pager -o cat {entries} | tail -n 1"),
    );
    assert_eq!(last.trim(), expected, "the panel's last word of its menu");
}

/// A suspend she asks herself, from her shell and not the shell's top bar:
/// refused by the session manager with its own words (roadmap M22.377,
/// `atomos_session_manager::caller`), as logind is not asked.
fn her_shell_s_suspend_is_refused(port: u16, key: &Path) {
    let refused = super::desktop::as_ada(
        port,
        key,
        "dbus-send --session --print-reply --dest=org.gnome.SessionManager \
         /org/gnome/SessionManager org.gnome.SessionManager.Suspend 2>&1; true",
        "the session manager asked to suspend by her shell",
    );
    println!(
        "{READ} the session manager's Suspend for ada's shell: {}",
        refused.trim()
    );
    let denied = "Error org.freedesktop.DBus.Error.AccessDenied: only the shell's top bar \
                  (atomos-shell-panel.service) may ask the machine's suspend: ";
    assert!(
        answer_line(&refused).starts_with(denied),
        "a suspend asked by her shell is not refused as asked by no top bar: {refused}"
    );
}

/// What lies beside the claim, read out: logind's answer to root, whether
/// polkit's name has an owner, the system bus's own rejections, which a
/// refusal by the bus's policy would leave, and the session manager's
/// word of logind.
fn logind_s_side_read(port: u16, root: &Path) {
    for (what, script) in [
        (
            "logind's CanSuspend to root",
            "busctl call org.freedesktop.login1 /org/freedesktop/login1 \
             org.freedesktop.login1.Manager CanSuspend 2>&1",
        ),
        (
            "polkit's name on the system bus",
            "busctl status org.freedesktop.PolicyKit1 2>&1 | head -n 3",
        ),
        (
            "the system bus's rejections",
            "journalctl -b -q --no-pager -o cat -u dbus.service --grep='Rejected' 2>&1 | tail -n 5",
        ),
        (
            "the session manager's word of logind",
            "journalctl -b -q --no-pager -o cat -u atomos-session-manager.service \
             --grep='logind' 2>&1 | tail -n 5",
        ),
    ] {
        println!(
            "{READ} {what}: {}",
            as_root(port, root, &format!("{script}; true")).trim()
        );
    }
}

/// The session manager's own word that logind did not say whether the
/// machine may take the action of `verb`, which it answered her with the
/// error `why` (`dbus-send`'s line, after `Error `): said once at the least
/// since the boot, and naming the error where the session manager passed
/// logind's on.
fn silent_logind_said(port: u16, root: &Path, verb: &str, why: &str) {
    let said = as_root(
        port,
        root,
        &format!(
            "journalctl -b -q --no-pager -o cat -u atomos-session-manager.service \
             MESSAGE_ID={} --grep='^{LOGIND_SILENT}{verb}: ' | tail -n 1; true",
            SESSION_END_ALLOWANCE_UNKNOWN.id()
        ),
    );
    let said = said.trim();
    println!("{READ} the session manager's word of logind's {verb}: {said}");
    assert!(
        said.starts_with(&format!("{LOGIND_SILENT}{verb}: ")),
        "the session manager answered {why:?} without saying logind did not answer"
    );
    let name = why.split(':').next().unwrap_or_default();
    assert!(
        name == "org.gnome.SessionManager.GeneralError" || said.contains(name),
        "the session manager passed on {name}, which logind did not answer: {said}"
    );
}

/// The columns of the bar's middle, where its clock is: the screen's middle
/// half, wide of the activities' button and the system area.
const CLOCK_COLUMNS: std::ops::Range<usize> = 320..960;

/// The setting the bar is seen to follow: whether its clock shows the
/// weekday, which gnome-desktop's schema has off and which adds a word of
/// some 25 pixels in front of the date.
const WEEKDAY: &str = "/org/gnome/desktop/interface/clock-show-weekday";

/// How many columns wider the clock is with its weekday at the least:
/// the columns its word lights vary with the day -- 14 for a Friday's
/// "Fri", the run of 2026-12-25 on build13, its letters narrow --, and 10
/// holds every day's word with room, well clear of [`CLOCK_SLACK`].
const WEEKDAY_COLUMNS: usize = 10;

/// How many columns the clock's width may change by itself: a minute's
/// digits drawn wider or narrower than the last's.
const CLOCK_SLACK: usize = 4;

/// The runtime drop-in that hides the person's settings from the bar: it
/// empties the unit's binds -- systemd keeps `BindPaths=` and
/// `BindReadOnlyPaths=` in one list, which an empty assignment of either
/// resets -- and binds the person's runtime directory again, so that the
/// bar still has her bus, and her settings alone are not there.
const UNBOUND: &str = "50-unbound.conf";

/// The width of the bar's clock in `picture`: the columns of
/// [`CLOCK_COLUMNS`] with a light pixel in the bar's rows, as its text is
/// white on the black bar.
fn clock_width(picture: &Picture) -> usize {
    CLOCK_COLUMNS
        .filter(|x| {
            (0..BAR_ROWS).any(|y| {
                picture.pixels[y * picture.width + x]
                    .iter()
                    .all(|channel| *channel > 128)
            })
        })
        .count()
}

/// The bar's clock widths seen until one is `ends`, within
/// [`Timeout::Answer`]: each screen's width, the ending one last. dconf's
/// writer tells GSettings on the bus, and the clock is drawn anew at the
/// next frame -- within some 2.5 s on a loaded build machine, drawn in
/// software.
fn clock_until(machine: &Machine, what: &str, ends: impl Fn(usize) -> bool) -> Vec<usize> {
    let deadline = Instant::now() + Timeout::Answer.duration();
    let seen = RefCell::new(Vec::new());
    super::desktop::first_screen_that(machine, what, |now| {
        let width = clock_width(now);
        let mut seen = seen.borrow_mut();
        seen.push(width);
        assert!(
            Instant::now() < deadline,
            "{what}: never followed: {seen:?}"
        );
        ends(width)
    });
    seen.into_inner()
}

/// The runtime drop-in that holds a part's start while its
/// [`holding_file`] is there.
const HOLD: &str = "60-held.conf";

/// The file whose being there holds `part`'s start.
fn holding_file(part: &str) -> String {
    format!("/run/atomos-shell-{part}-held")
}

/// `shell_part`'s unit stopped, its start held until [`released_and_started`]:
/// by a runtime drop-in's condition on its [`holding_file`] -- the
/// compositor's unit upholds it (`Upholds=`) and would start it again at
/// once, and a runtime mask does not hide a unit of `/etc/systemd/system`.
fn stopped_and_held(port: u16, root: &Path, shell_part: &str) {
    let (unit, held) = (unit(shell_part), holding_file(shell_part));
    let drop_ins = format!("/run/systemd/system/{unit}.d");
    as_root(
        port,
        root,
        &format!(
            "mkdir -p {drop_ins} && printf '[Unit]\\nConditionPathExists=!{held}\\n' > \
             {drop_ins}/{HOLD} && touch {held} && systemctl daemon-reload && systemctl stop {unit}"
        ),
    );
}

/// `shell_part`'s unit held by [`stopped_and_held`] started again, its hold gone.
fn released_and_started(port: u16, root: &Path, shell_part: &str) {
    let (unit, held) = (unit(shell_part), holding_file(shell_part));
    let drop_ins = format!("/run/systemd/system/{unit}.d");
    as_root(
        port,
        root,
        &format!(
            "rm {drop_ins}/{HOLD} {held} && rmdir --ignore-fail-on-non-empty {drop_ins} && \
             systemctl daemon-reload && systemctl start {unit}"
        ),
    );
}

/// The panel's unit started anew, after `prepared`, where given, is run as
/// root: the clock's width once the compositor served the new process and
/// its bar is drawn still. The unit's start is held while it is stopped
/// ([`stopped_and_held`]) so that a frame
/// without the bar is drawn before the new bar: a restart takes some
/// 100 ms, less than the frame a machine drawing in software may take, and
/// the new bar's clock may be as wide as the old one's.
fn the_bar_again(
    machine: &Machine,
    (port, root): (u16, &Path),
    prepared: Option<&str>,
    what: &str,
) -> usize {
    let unit = unit("panel");
    if let Some(script) = prepared {
        as_root(port, root, script);
    }
    let now = as_root(port, root, "date +%s.%N");
    let since: f64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"));
    let asked = Instant::now();
    stopped_and_held(port, root, "panel");
    let stopped = Instant::now();
    // The old bar gone first: a frame without a bar across the top, the
    // time from the stop to it, and each frame's bar and clock, read.
    let deadline = stopped + Timeout::Answer.duration();
    let frames = RefCell::new(Vec::new());
    super::desktop::first_screen_that(machine, what, |now| {
        let share = top_share(now, BAR_ROWS, BAR, 8);
        let width = clock_width(now);
        let mut frames = frames.borrow_mut();
        frames.push(format!(
            "{:.2}s {share:.2} {width}",
            stopped.elapsed().as_secs_f64()
        ));
        assert!(
            Instant::now() < deadline,
            "{what}: the old bar stayed: {frames:?}"
        );
        share < 0.85 || width == 0
    });
    let gone = asked.elapsed().as_secs_f64();
    let frames = frames.into_inner();
    released_and_started(port, root, "panel");
    // The panel's process ended, by the machine's clock from just before
    // the stop was asked: the time from its end to the first frame
    // without its bar is the screen's lag behind the kill (block
    // 00-ghostframe), read across the two clocks within the one SSH
    // answer between them.
    let ended = said_in_the_journal(
        port,
        root,
        since,
        &format!("Stopped {unit}"),
        Timeout::Answer.duration(),
    );
    println!(
        "{READ} {what}: the panel's process ended {:.2} s after the restart was asked; the first \
         frame without its bar {:.2} s after its end",
        ended - since,
        gone - (ended - since)
    );
    let served = entry_in_the_journal(
        port,
        root,
        since,
        (&[&COMPOSITOR_SHELL_PART_SERVED], PANEL_SERVED),
        Timeout::Answer.duration(),
    );
    let width = clock_width(&bar_drawn(machine, what));
    println!(
        "{READ} {what}: frames from its restart until the old bar was gone (time, bar, clock): \
         {frames:?}; served {:.2} s after the restart began; drawn still after {:.2} s",
        served - since,
        stopped.elapsed().as_secs_f64()
    );
    width
}

/// The place of her home the bar reads -- her settings' -- and its base
/// are hers, 0700, before any setting is made.
fn her_home_places_are_hers(port: u16, root: &Path) {
    let places = as_root(
        port,
        root,
        "stat -c '%n %U %a %F' /home/ada/.config /home/ada/.config/dconf; ls -A \
         /home/ada/.config/dconf",
    );
    println!("{READ} the places of her home the bar sees, before any setting:\n{places}");
    for place in [".config", ".config/dconf"] {
        assert!(
            places
                .lines()
                .any(|line| line == format!("/home/ada/{place} ada 700 directory")),
            "{place}: {places}"
        );
    }
    a_link_of_hers_is_not_followed_out_of_her_home(port, root);
}

/// The image's rule of her home's places, applied by systemd-tmpfiles as
/// root, as the boot applies it, to a home of hers -- a directory of a
/// root's one, `/var/tmp`, made hers -- whose `.config` she made a link to
/// a directory of root's: systemd refuses the path's passing from her
/// directory to root's ("unsafe path transition"), makes nothing through
/// the link, and ends with `EX_CANTCREAT`, which
/// `systemd-tmpfiles-setup.service` counts a success (tmpfiles.d(5)).
fn a_link_of_hers_is_not_followed_out_of_her_home(port: u16, root: &Path) {
    let said = as_root(
        port,
        root,
        &format!(
            "home=$(mktemp -d /var/tmp/atomos-home-XXXXXX) && target=$(mktemp -d \
             /var/tmp/atomos-root-XXXXXX) && chown ada:ada \"$home\" && ln -s \"$target\" \
             \"$home/.config\" && chown -h ada:ada \"$home/.config\" && sed \"s|/home/ada|$home|\" \
             {rules} > \"$home.conf\"; systemd-tmpfiles --create \"$home.conf\" 2>&1; echo \"exit \
             $?\"; ls -A \"$target\" | sed 's/^/through the link: /'; rm -rf \"$home\" \
             \"$home.conf\" \"$target\"",
            rules = atomos_modules::storage::SESSION_PLACES
        ),
    );
    println!("{READ} a link of hers out of her home, as the boot applies the rule:\n{said}");
    assert!(said.contains("Detected unsafe path transition"), "{said}");
    assert!(said.lines().any(|line| line == "exit 73"), "{said}");
    assert!(!said.contains("through the link: "), "{said}");
}

/// A setting changed in her first session on a fresh account is followed
/// by the bar in that session (the coordinator's ruling (b) of 2026-12-23): the places of her home
/// the bar reads were made hers before the session, empty, so that the bar
/// sees the settings' database dconf's writer makes there. The clock shows
/// the weekday as she turns it on and hides it as she turns it off; and
/// the bar whose unit no longer binds her settings -- the breaker --
/// follows neither, until the bind is back. Settings a link of hers hands
/// it that are not hers it does not read
/// ([`settings_not_hers_are_not_read`]).
pub(crate) fn the_bar_follows_a_setting_she_changes_in_her_first_session(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    use super::desktop::{Setting, her_setting};

    her_home_places_are_hers(port, root);
    let narrow = clock_width(&bar_drawn(machine, "the bar before her setting"));
    her_setting(port, key, WEEKDAY, Setting::Boolean(true));
    let widened = clock_until(machine, "her weekday turned on", |width| {
        width >= narrow + WEEKDAY_COLUMNS
    });
    println!("{READ} the clock {narrow} columns wide, its weekday turned on: {widened:?}");
    assert!(
        widened
            .last()
            .is_some_and(|width| *width >= narrow + WEEKDAY_COLUMNS),
        "the bar did not follow her setting: {narrow} -> {widened:?}"
    );
    her_setting(port, key, WEEKDAY, Setting::Boolean(false));
    let narrowed = clock_until(machine, "her weekday turned off", |width| {
        width.abs_diff(narrow) <= CLOCK_SLACK
    });
    println!("{READ} its weekday turned off: {narrowed:?}");
    assert!(
        narrowed
            .last()
            .is_some_and(|width| width.abs_diff(narrow) <= CLOCK_SLACK),
        "the bar did not follow her setting back: {narrow} -> {narrowed:?}"
    );
    // The breaker: the bar started without her settings bound sees neither
    // the change nor the database, the whole time it is watched.
    let unit = unit("panel");
    let path = format!("/run/systemd/system/{unit}.d");
    let uid = as_root(port, root, "id -u ada").trim().to_owned();
    let own = unit.trim_end_matches(".service");
    let unbound = the_bar_again(
        machine,
        (port, root),
        Some(&format!(
            "mkdir -p {path} && printf '[Service]\\nBindPaths=\\nBindPaths=/run/user/{uid}:/run/{own}/runtime\\n' \
             > {path}/{UNBOUND} && systemctl daemon-reload"
        )),
        "the bar without her settings",
    );
    her_setting(port, key, WEEKDAY, Setting::Boolean(true));
    #[expect(
        clippy::disallowed_methods,
        reason = "the breaker's subject: that the bar does not follow is read after a span, four times the 2.5 s it took to follow where it could, and no event says that nothing is drawn"
    )]
    std::thread::sleep(Duration::from_secs(10));
    let ignored = clock_width(&bar_drawn(machine, "the bar without her settings"));
    println!(
        "{READ} the bar without her settings bound, {unbound} columns, her weekday turned on: \
         {ignored} columns 10 s later"
    );
    assert!(
        ignored.abs_diff(unbound) <= CLOCK_SLACK,
        "the breaker did not break: the bar followed a setting it cannot read: {unbound} -> \
         {ignored}"
    );
    let bound = the_bar_again(
        machine,
        (port, root),
        Some(&format!("rm -r {path} && systemctl daemon-reload")),
        "the bar with her settings again",
    );
    let seen = as_root(
        port,
        root,
        &format!(
            "ls -la /home/ada/.config/dconf; grep -c -a clock-show-weekday \
             /home/ada/.config/dconf/user; systemctl show --property=BindPaths \
             --property=BindReadOnlyPaths {unit}; nsenter --target=$(systemctl show \
             --property=MainPID --value {unit}) --mount ls -la /run/{own}/config/dconf; \
             journalctl --no-pager --quiet -b -o cat -u {unit} -n 5"
        ),
    );
    println!(
        "{READ} the bar with her settings bound again: {bound} columns; what it sees:\n{seen}"
    );
    assert!(
        bound >= narrow + WEEKDAY_COLUMNS,
        "the bar did not read her setting as it started: {narrow} -> {bound}"
    );
    her_setting(port, key, WEEKDAY, Setting::Boolean(false));
    let back = clock_until(machine, "her weekday turned off again", |width| {
        width.abs_diff(narrow) <= CLOCK_SLACK
    });
    assert!(
        back.last()
            .is_some_and(|width| width.abs_diff(narrow) <= CLOCK_SLACK),
        "{back:?}"
    );
    settings_not_hers_are_not_read(machine, (port, key, root), narrow);
}

/// Requirement: the coordinator's ruling on the bind of a part's settings
/// (block shellinimage, 2026-12-25) -- nothing she could not read herself
/// is read by a part. systemd binds her settings' directory as root,
/// following a link she lays where it would be; the bar judges the
/// directory mounted, not the path. Technique: a link of hers, to two
/// directories she cannot reach -- root's, below `/root`, and another
/// person's (the next uid's), below a home of theirs that is `0700` --,
/// each holding her own database with the weekday turned on, readable
/// once reached; the bar started anew over each. Oracle: the bar shows
/// the clock `narrow`, her own setting's, never the weekday the foreign
/// database holds; it says so in one entry of `shell-settings-not-own`,
/// found by its identity (`atomos_journal::identity`, decision 0256), naming the place
/// and the owner it found; and the place stands read-only in its mount
/// table. Her own directory back, the bar reads hers again and says no
/// entry of it.
fn settings_not_hers_are_not_read(
    machine: &Machine,
    (port, key, root): (u16, &Path, &Path),
    narrow: usize,
) {
    use super::desktop::{Setting, as_ada, her_setting};

    let unit = unit("panel");
    let own = unit.trim_end_matches(".service");
    let place = format!("/run/{own}/config/dconf");
    let uid: u32 = as_root(port, root, "id -u ada")
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("ada's uid"));
    let other = uid + 1;
    her_setting(port, key, WEEKDAY, Setting::Boolean(true));
    let laid = as_root(
        port,
        root,
        &format!(
            "install -d -m 700 /root/foreign && install -d -m 755 /root/foreign/dconf && \
             install -m 644 /home/ada/.config/dconf/user /root/foreign/dconf/user && \
             install -d -m 700 -o {other} -g {other} /var/tmp/other && \
             install -d -m 755 -o {other} -g {other} /var/tmp/other/dconf && \
             install -m 644 -o {other} -g {other} /home/ada/.config/dconf/user \
             /var/tmp/other/dconf/user && stat -c '%n %u %a' /root/foreign/dconf \
             /var/tmp/other/dconf"
        ),
    );
    println!("{READ} the directories she cannot reach, each with her weekday on:\n{laid}");
    her_setting(port, key, WEEKDAY, Setting::Boolean(false));
    for (foreign, owner) in [("/root/foreign/dconf", 0), ("/var/tmp/other/dconf", other)] {
        as_ada(
            port,
            key,
            &format!("mv ~/.config/dconf ~/.config/dconf.hers && ln -s {foreign} ~/.config/dconf"),
            "her link laid",
        );
        let since = as_root(port, root, "date +%s.%N");
        let width = the_bar_again(
            machine,
            (port, root),
            None,
            &format!("the bar over her link to {foreign}"),
        );
        let seen = as_root(
            port,
            root,
            &format!(
                "pid=$(systemctl show --property=MainPID --value {unit}); awk '$5 == \"{place}\" \
                 {{print $6}}' /proc/$pid/mountinfo; {}",
                entries::command(&format!("-u {unit} --since=@{}", since.trim()), &[])
            ),
        );
        println!(
            "{READ} the bar over her link to {foreign}: {width} columns; its mount's options and \
             its entries of {}:\n{seen}",
            SHELL_SETTINGS_NOT_OWN.name
        );
        assert!(
            width.abs_diff(narrow) <= CLOCK_SLACK,
            "the bar read the settings of {foreign}: {narrow} -> {width}"
        );
        assert!(
            seen.lines()
                .next()
                .is_some_and(|options| options.split(',').any(|option| option == "ro")),
            "{place} is not read-only in the bar's namespace:\n{seen}"
        );
        // One entry, naming the place and whose it found it.
        let said = entries::texts(&seen, &[&SHELL_SETTINGS_NOT_OWN]);
        assert!(
            matches!(&said[..], [entry] if entry.contains(&place)
                && entry.contains(&format!("it is uid {owner}'s, not uid {uid}'s"))),
            "the bar did not say once whose settings it was handed:\n{seen}"
        );
        as_ada(
            port,
            key,
            "rm ~/.config/dconf && mv ~/.config/dconf.hers ~/.config/dconf",
            "her own directory back",
        );
    }
    let since = as_root(port, root, "date +%s.%N");
    let back = the_bar_again(
        machine,
        (port, root),
        None,
        "the bar over her own settings again",
    );
    let written = as_root(
        port,
        root,
        &format!(
            "{}; rm -r /root/foreign /var/tmp/other",
            entries::command(&format!("-u {unit} --since=@{}", since.trim()), &[])
        ),
    );
    let said = entries::texts(&written, &[&SHELL_SETTINGS_NOT_OWN]);
    assert!(
        back.abs_diff(narrow) <= CLOCK_SLACK && said.is_empty(),
        "the bar over her own settings again: {narrow} -> {back}:\n{said:?}"
    );
}

/// The time a line of `journalctl -o short-unix` starts with, in seconds,
/// where it contains `words` and that time is at or after `since`.
///
/// `--since` alone does not hold the second condition: journalctl seeks by
/// the time journald received an entry (its header's, in systemd 257's
/// `sd_journal_seek_realtime_usec`), while `short-unix` prints the time its
/// sender's datagram reached the socket (`_SOURCE_REALTIME_TIMESTAMP`,
/// journald's `SCM_TIMESTAMP`, in `parse_display_realtime`). A busy
/// journald receives a line sent just before `since` after it: systemd's
/// `Started` of a start begun before a unit was mended, printed 0.00 s
/// before the mend (a capture of 2026-12-25). A line counts from the time
/// it was said, the time it shows.
fn said_from(line: &str, since: f64, words: &str) -> Option<f64> {
    let at: f64 = line.split_whitespace().next()?.parse().ok()?;
    (at >= since && line.contains(words)).then_some(at)
}

/// The time of the first line of the journal said at or after `since` (a
/// `short-unix` stamp) that contains `words` ([`said_from`]), waited for
/// until `within` ([`said_in_the_journal_of`]).
fn said_in_the_journal(port: u16, root: &Path, since: f64, words: &str, within: Duration) -> f64 {
    said_in_the_journal_of(port, root, ("", since), words, within)
}

/// What the shell's parts' entries of their serving
/// ([`COMPOSITOR_SHELL_PART_SERVED`]) start with for the panel.
const PANEL_SERVED: &str = "the desktop shell's panel is served, process";

/// What they start with for the overview.
const OVERVIEW_SERVED: &str = "the desktop shell's overview is served, process";

/// The time of the first entry of the compositor's said at or after
/// `since` that is an instance of any of `messages` and whose text holds
/// `words` -- what the entry names, never which message it is -- waited
/// for until `within` ([`said_in_the_journal_of`]).
fn entry_in_the_journal(
    port: u16,
    root: &Path,
    since: f64,
    (messages, words): (&[&Message], &str),
    within: Duration,
) -> f64 {
    let selected = format!("SYSLOG_IDENTIFIER={IDENTIFIER}");
    let names: Vec<&str> = messages.iter().map(|message| message.name).collect();
    found_in_the_followed_journal(
        port,
        root,
        (
            &entries::command(&format!("-b --since=@{since:.6} --follow {selected}"), &[]),
            within,
        ),
        |line| {
            let said = entries::Said::of_line(line)?;
            let at = said.at()?;
            (at >= since
                && messages.iter().any(|message| said.is(message))
                && said.text().contains(words))
            .then_some(at)
        },
    )
    .unwrap_or_else(|why| {
        panic!(
            "{words:?} was not said within {within:?} from {since} in the entries of {names:?} \
             of {selected:?}:\n{why}"
        )
    })
}

/// [`said_in_the_journal`] of the entries `selected` keeps -- journalctl's
/// matches, `_SYSTEMD_USER_UNIT=<unit>` say, never a `MESSAGE_ID`, which a
/// stream's entry does not carry ([`entry_in_the_journal`]); every
/// entry where it is empty: the journal followed over one login, each line
/// read as journald writes it, and the follow ended by the machine's own
/// `timeout` at `within` should the line not come.
pub(crate) fn said_in_the_journal_of(
    port: u16,
    root: &Path,
    (selected, since): (&str, f64),
    words: &str,
    within: Duration,
) -> f64 {
    found_in_the_followed_journal(
        port,
        root,
        (
            &format!(
                "journalctl --no-pager --quiet -b -o short-unix --since=@{since:.6} --follow \
                 {selected}"
            ),
            within,
        ),
        |line| said_from(line, since, words),
    )
    .unwrap_or_else(|why| {
        panic!(
            "{words:?} was not said within {within:?} from {since} in the entries of \
             {selected:?}:\n{why}"
        )
    })
}

/// What `finds` finds first among the lines of `command`, a journalctl that
/// follows the journal, run by root over one login and ended by the
/// machine's own `timeout` at `within` should the line not come; else the
/// last lines it wrote.
fn found_in_the_followed_journal(
    port: u16,
    root: &Path,
    (command, within): (&str, Duration),
    mut finds: impl FnMut(&str) -> Option<f64>,
) -> Result<f64, String> {
    let mut follow = super::login::ssh_as(
        "root",
        port,
        root,
        &format!("timeout {} {command}", within.as_secs().max(1)),
    )
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()
    .expect("ssh runs; the effect stage checks that it is installed");
    let said = follow.stdout.take().expect("its output");
    let mut last = std::collections::VecDeque::new();
    let found = std::io::BufReader::new(said)
        .lines()
        .map_while(Result::ok)
        .find_map(|line| {
            let at = finds(&line);
            if last.len() == 40 {
                last.pop_front();
            }
            last.push_back(line);
            at
        });
    let _killed = follow.kill();
    let _ = follow.wait();
    found.ok_or_else(|| Vec::from(last).join("\n"))
}

/// The wait of a part's unit before its `restart`-th restart in a
/// session, in seconds: systemd's `RestartSteps=`, growing from
/// [`FIRST_WAIT`] to [`LONGEST_WAIT`] by the same factor at each step.
fn wait_before(restart: u32) -> f64 {
    let step = f64::from(restart.saturating_sub(1)).min(STEPS);
    FIRST_WAIT * (LONGEST_WAIT / FIRST_WAIT).powf(step / STEPS)
}

/// A killed panel's way back, in seconds from its unit's word of its end:
/// when its unit scheduled its restart, when the compositor served its
/// first connection; and the unit's count of restarts then.
struct Back {
    /// Its unit's wait: the end to the restart scheduled.
    waited: f64,
    /// The end to the new process's first connection served.
    served: f64,
    /// `NRestarts` once it is back.
    restarts: u32,
}

/// The panel killed, and back ([`Back`]), its restart scheduled at its
/// wait ([`wait_before`]) and its process served within
/// [`Timeout::Answer`], a liveness bound: how long a start takes is the
/// laptop's to measure (M22.12), not a loaded build machine's.
fn killed_and_back(port: u16, root: &Path) -> Back {
    let unit = unit("panel");
    let now = as_root(port, root, "date +%s.%N");
    let since: f64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"));
    as_root(
        port,
        root,
        &format!("systemctl kill --signal=SIGKILL --kill-whom=main {unit}"),
    );
    let ended = said_in_the_journal(
        port,
        root,
        since,
        &format!("{unit}: Main process exited, code=killed, status=9/KILL"),
        Timeout::Answer.duration(),
    );
    let scheduled = said_in_the_journal(
        port,
        root,
        ended,
        &format!("{unit}: Scheduled restart job, restart counter is at"),
        Timeout::Answer.duration(),
    );
    let served = entry_in_the_journal(
        port,
        root,
        scheduled,
        (&[&COMPOSITOR_SHELL_PART_SERVED], PANEL_SERVED),
        Timeout::Answer.duration(),
    );
    let restarts = property(port, root, &unit, "NRestarts");
    let restarts: u32 = restarts
        .parse()
        .unwrap_or_else(|_| panic!("NRestarts of {unit}: {restarts}"));
    let back = Back {
        waited: scheduled - ended,
        served: served - ended,
        restarts,
    };
    let wait = wait_before(restarts);
    println!(
        "{READ} the panel killed: its restart {restarts} scheduled after {:.3} s (its wait \
         {wait:.3} s), served after {:.3} s",
        back.waited, back.served
    );
    assert!(
        back.waited > wait - 0.02 && back.waited < wait + WAIT_SLACK,
        "restart {restarts} was scheduled after {:.3} s, not at its wait of {wait:.3} s",
        back.waited
    );
    back
}

/// A component killed [`LOOP`] times in a row comes back every time, each
/// restart scheduled at its wait -- 0.1 s growing to 5 s in six steps, never
/// given up -- and served once started: the panel's, as the one each person
/// sees. That it is back within its wait and 0.9 s (M22.12) is measured on
/// the laptop. Answers the unit's count of restarts after the loop.
pub(crate) fn a_killed_component_comes_back(port: u16, root: &Path) -> u32 {
    let first = killed_and_back(port, root).restarts;
    let mut counted = first;
    let mut backs = Vec::new();
    for _ in 1..LOOP {
        let back = killed_and_back(port, root);
        backs.push(format!("{:.3}/{:.3}", back.waited, back.served));
        counted = back.restarts;
    }
    println!(
        "{READ} the panel killed {LOOP} times in a row, scheduled/served after (s): {}; \
         {counted} restarts counted",
        backs.join(", ")
    );
    assert_eq!(counted, first + u32::try_from(LOOP - 1).unwrap_or(u32::MAX));
    // The last wait the longest: the loop costs the machine one start in
    // five seconds at most.
    assert!(
        (wait_before(counted) - LONGEST_WAIT).abs() < 0.001,
        "the waits did not grow to 5 s by restart {counted}"
    );
    counted
}

/// The overview opened by Super, wholly open -- its own colour round its
/// workspace, a fifth of the screen and more --, and closed again by
/// Escape. Waited for, not waited to settle: its windows' pictures are
/// live.
fn the_overview_opened_and_closed(machine: &Machine, what: &str) {
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    super::desktop::first_screen_that(machine, what, |picture| {
        picture.share_of(atomos_palette::BACKDROP, 2) > 0.15
    });
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// When the session's compositor that serves now started, as a
/// `short-unix` stamp of the journal, to the second: what the first
/// overview of the session it serves is read from, never an earlier
/// compositor's of the same boot.
pub(crate) fn session_started(port: u16, root: &Path) -> f64 {
    let started = as_root(
        port,
        root,
        "systemctl show --property=ExecMainStartTimestamp --timestamp=unix --value \
         atomos-desktop.service",
    );
    started
        .trim()
        .trim_start_matches('@')
        .parse()
        .unwrap_or_else(|_| panic!("the session's start: {started}"))
}

/// The machine's time now, as a `short-unix` stamp of the journal.
pub(crate) fn machine_now(port: u16, root: &Path) -> f64 {
    let now = as_root(port, root, "date +%s.%N");
    now.trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"))
}

/// A part of the shell whose main loop hangs is ended and its unit starts
/// it again (`desktop::liveness`, the coordinator's ruling of 2026-12-25):
/// the overview's process held by `SIGSTOP`, as a loop held for good is
/// to the compositor, Super opens the overview -- its surface due to show,
/// the moment the compositor asks the part whether it answers. Within the
/// answer's bound and a start, the compositor says it sent `SIGKILL`
/// through the part's pidfd, systemd says the main process was killed by
/// it, and the compositor serves a new process of the part's unit. Its
/// surface is back: the overview opened again asks the new process as its
/// surface is due to show, and it answers within the bound -- no second
/// "did not answer" is said.
pub(crate) fn a_hung_part_is_ended_and_its_unit_starts_it_again(
    machine: &Machine,
    port: u16,
    root: &Path,
) {
    let unanswered_words = format!(
        "the desktop shell's overview did not answer a ping within {} ms",
        ANSWER_BOUND.as_millis()
    );
    let unit = unit("overview");
    the_overview_opened_and_closed(machine, "the overview before its part hangs");
    let held = property(port, root, &unit, "MainPID");
    let since = machine_now(port, root);
    as_root(
        port,
        root,
        &format!("systemctl kill --signal=SIGSTOP --kill-whom=main {unit}"),
    );
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The answer's bound, then the end said; a loaded machine's margin on
    // top.
    let within = ANSWER_BOUND + Timeout::Answer.duration();
    let ended = entry_in_the_journal(
        port,
        root,
        since,
        (
            &[&COMPOSITOR_SHELL_PART_ENDED],
            &format!("{unanswered_words}: SIGKILL sent through the pidfd of its process"),
        ),
        within,
    );
    let killed = said_in_the_journal(
        port,
        root,
        since,
        &format!("{unit}: Main process exited, code=killed, status=9/KILL"),
        within,
    );
    // Served twice: a part connects for its private protocol and for GTK,
    // each said as the grant judges it; the second is the one its surface
    // comes on.
    let served = entry_in_the_journal(
        port,
        root,
        killed,
        (&[&COMPOSITOR_SHELL_PART_SERVED], OVERVIEW_SERVED),
        Timeout::Answer.duration(),
    );
    let served = entry_in_the_journal(
        port,
        root,
        served + 0.000_001,
        (&[&COMPOSITOR_SHELL_PART_SERVED], OVERVIEW_SERVED),
        Timeout::Answer.duration(),
    );
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let again = property(port, root, &unit, "MainPID");
    println!(
        "{READ} the overview held: ended {:.3} s after it was held, served again {:.3} s \
         after its end, process {held} then {again}",
        ended - since,
        served - killed
    );
    assert_ne!(again, held, "the overview's unit kept its held process");
    assert_ne!(again, "0", "the overview's unit is not running again");
    let asked = machine_now(port, root);
    the_overview_opened_and_closed(machine, "the overview after its part is back");
    // The journal followed past the bound of the ping its showing sent the
    // new process, with the same margin: the entry is its silence, never
    // said while it answers.
    let written = as_root(
        port,
        root,
        &format!(
            "timeout {} {} 2>/dev/null || true",
            within.as_secs(),
            entries::command(
                &format!("-b --since=@{asked:.6} --follow SYSLOG_IDENTIFIER={IDENTIFIER}"),
                &[]
            )
        ),
    );
    let unanswered = entries::texts(&written, &[&COMPOSITOR_SHELL_PART_ENDED]);
    assert!(
        !unanswered
            .iter()
            .any(|text| text.contains(unanswered_words.as_str())),
        "the overview's new process did not answer the ping its showing sent: {unanswered:?}"
    );
}

/// What the compositor says as the overview's component draws its first
/// picture unseen, held ready (`atomos_compositor::desktop`'s `ready`).
const HELD_READY: &str = "the overview's component is held ready: its first picture drawn unseen";

/// What it says of an opening whose component's picture was there.
const OPENED_READY: &str = "the overview opened with its component's picture ready";

/// What it says of an opening with no component to come with it.
const OPENED_UNCONNECTED: &str = "the overview opened with no component connected";

/// What it says of an opening that awaited its component's first picture.
const OPENED_AWAITED: &str = "the overview opened after its component's first picture was awaited";

/// The colour of the dock's background (`.dash-background`, the shell's
/// `style.css`: `$system_overlay_bg_color`, #38383b), which the overview's
/// component draws opaque, at full opacity in every frame the overview
/// shows (`Desktop::placed_windows`).
const DASH: [u8; 3] = [0x38, 0x38, 0x3b];

/// The band of the desktop machine's 1280 x 800 screen the dock stands in:
/// its bottom hundred rows.
const DOCK_BAND: Region = Region {
    left: 0,
    top: 700,
    right: 1279,
    bottom: 799,
};

/// How an opening of the overview went: what the compositor said of its
/// component -- ready, awaited, with none, or late -- and whether the first
/// screen that showed the overview showed the component's dock.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Opening {
    /// The compositor's word of it.
    said: String,
    /// The share of the dock's colour in the dock's band of the first
    /// screen of the overview.
    dock: f64,
}

impl Opening {
    /// Whether it opened whole: its component's picture ready as it was
    /// asked for, and its dock on the first screen of the overview.
    fn is_whole(&self) -> bool {
        self.said == OPENED_READY && self.dock > 0.05
    }
}

/// The opening of the overview Super gives, read -- what the compositor
/// says of it since the press, and the first screen that shows the
/// overview -- and the overview left by Escape: the claim of the first
/// overview's oracle, which its breaker reads too. The screen is read
/// every [`super::desktop::first_screen_that`] look, too seldom to see
/// each frame of the passage: the compositor's word, said as the passage
/// starts, holds for every frame of it -- the component, drawn at full
/// opacity in each frame the overview shows, there from its first or not
/// at all --, and the screen proves the component's picture was its
/// dock.
fn an_opening(machine: &Machine, (port, root): (u16, &Path), what: &str) -> Opening {
    let pressed = machine_now(port, root);
    machine
        .press(&["meta_l"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let screen = super::desktop::first_screen_that(machine, what, |picture| {
        picture.share_of(atomos_palette::BACKDROP, 2) > 0.15
    });
    let said = opening_said(port, root, (pressed, what));
    machine
        .press(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Opening {
        said,
        dock: screen.part(DOCK_BAND).share_of(DASH, 2),
    }
}

/// What the compositor said of the first opening of the overview since
/// `pressed`, on the machine's clock -- opened, or late -- waited for
/// within an answer's bound; the test failed as `what` where it said none.
fn opening_said(port: u16, root: &Path, (pressed, what): (f64, &str)) -> String {
    let selected = format!("SYSLOG_IDENTIFIER={IDENTIFIER}");
    let said = RefCell::new(String::new());
    found_in_the_followed_journal(
        port,
        root,
        (
            &entries::command(
                &format!("-b --since=@{pressed:.6} --follow {selected}"),
                &[],
            ),
            Timeout::Answer.duration(),
        ),
        |line| {
            let entry = entries::Said::of_line(line)?;
            let at = entry.at()?;
            (at >= pressed
                && (entry.is(&COMPOSITOR_OVERVIEW_OPENED) || entry.is(&COMPOSITOR_OVERVIEW_LATE)))
            .then(|| {
                said.replace(entry.text().to_owned());
                at
            })
        },
    )
    .unwrap_or_else(|why| panic!("{what}: no opening said since {pressed}:\n{why}"));
    said.into_inner()
}

/// The first overview of a session, started at `since` on the machine's
/// clock and named `start` in the lines (the owner, 2026-12-29 11:10: the
/// first press of Super after a start showed the search and the dock two
/// to three seconds after the overview): the overview's component, served
/// as the session starts, draws its first picture unseen before any press
/// -- held ready, which the compositor says --, and the first press opens
/// the overview with it, which the compositor says as ready: no frame of
/// the opening shows the overview without its search and dock. The time
/// from the component's connection to its picture held ready -- what its
/// start cost, which the first press paid before -- is read.
pub(crate) fn the_first_overview_of_a_session_opens_whole(
    machine: &Machine,
    port: u16,
    root: &Path,
    (start, since): (&str, f64),
) {
    let served = entry_in_the_journal(
        port,
        root,
        since,
        (&[&COMPOSITOR_SHELL_PART_SERVED], OVERVIEW_SERVED),
        Timeout::Boot.duration(),
    );
    let ready = entry_in_the_journal(
        port,
        root,
        served,
        (&[&COMPOSITOR_OVERVIEW_READY], HELD_READY),
        Timeout::Boot.duration(),
    );
    let pressed = machine_now(port, root);
    println!(
        "{READ} {start}: the overview's component held ready {:.3} s after it was served, \
         Super pressed {:.3} s after",
        ready - served,
        pressed - ready
    );
    let opening = an_opening(
        machine,
        (port, root),
        &format!("the first overview of {start}"),
    );
    println!("{READ} {start}: the first overview {opening:?}");
    assert!(
        opening.is_whole(),
        "{start}: the first overview: {opening:?}"
    );
}

/// The claim of the first overview broken by the preparation left out --
/// its oracle, [`an_opening`], reads the opening not whole -- twice: the
/// overview's component stopped, its start held ([`stopped_and_held`]) --
/// else the compositor's unit, which upholds it, would start it again
/// before the press --, Super opens the overview with no component to come
/// with it, said so, and no dock on the screen; and started again, Super
/// pressed at once, as its unit says it started (`Type=exec`) -- before
/// its first picture, which takes its toolkit's start, some hundreds of
/// milliseconds on the machine -- opens the overview with its picture
/// awaited, or with none yet connected, never ready. Started once more and
/// held ready, the first press opens it whole again
/// ([`the_first_overview_of_a_session_opens_whole`]).
pub(crate) fn the_first_overview_breaks_without_its_component_held_ready(
    machine: &Machine,
    port: u16,
    root: &Path,
) {
    stopped_and_held(port, root, "overview");
    // Without its component the compositor answers Escape itself.
    let stopped = an_opening(machine, (port, root), "the overview without its component");
    println!("{READ} the overview's component stopped: {stopped:?}");
    assert_eq!(stopped.said, OPENED_UNCONNECTED);
    assert!(!stopped.is_whole(), "{stopped:?}");
    released_and_started(port, root, "overview");
    let early = an_opening(
        machine,
        (port, root),
        "the overview as its component starts",
    );
    println!("{READ} the overview's component pressed for as it starts: {early:?}");
    assert!(
        early.said.starts_with(OPENED_AWAITED) || early.said == OPENED_UNCONNECTED,
        "{early:?}"
    );
    assert!(!early.is_whole(), "{early:?}");
    // A first picture an opening awaited and showed is never drawn unseen,
    // nor said held ready: the component started once more, undisturbed.
    let started = machine_now(port, root);
    as_root(
        port,
        root,
        &format!("systemctl restart {}", unit("overview")),
    );
    the_first_overview_of_a_session_opens_whole(
        machine,
        port,
        root,
        ("the overview's component started again", started),
    );
}

/// The folder [`a_folder_typed_after_super_opens_at_return`] has the
/// person's search open: the hardware harness's files-resize's, in ada's
/// home.
const SEARCHED_FOLDER: &str = "filesgrid";

/// How many empty files it holds, as files-resize's does.
const SEARCHED_FOLDER_FILES: u32 = 2_000;

/// How many times [`a_folder_typed_after_super_opens_at_return`] types it
/// (the coordinator's ruling of 2026-12-29: ten rounds, the overview closed
/// between them).
const SEARCH_ROUNDS: usize = 10;

/// Files' unit in ada's session, as its activation names it.
const FILES_UNIT: &str = "app-de.ts13.atomos.Files.service";

/// What ada's script says of a process of Files' unit that watches the
/// [`SEARCHED_FOLDER`], one line each: `watched by <pid>` -- the inotify
/// watch on the folder's inode that its window holds on the folder it shows
/// (`atomos-files`'s `Browser::watched`), which the kernel lists in the
/// process's `fdinfo`, the inode in hex. Nothing where the unit runs no
/// process, or none of them shows the folder.
fn folder_watched_by_files() -> String {
    format!(
        "inode=$(printf 'ino:%x ' \"$(stat -c %i ~/{SEARCHED_FOLDER})\") && \
         group=$(systemctl --user show -p ControlGroup --value {FILES_UNIT}) && \
         if [ -n \"$group\" ]; then \
           for process in $(cat \"/sys/fs/cgroup$group/cgroup.procs\"); do \
             if grep -qsF \"$inode\" /proc/$process/fdinfo/*; then echo \"watched by $process\"; fi; \
           done; \
         fi"
    )
}

/// The overview's component started anew, as its unit's restart does, and
/// served again by the compositor: Super pressed now opens the overview
/// before the new component's first picture, some hundreds of milliseconds
/// after its connection on the machine, or with it, should the picture
/// have come first.
fn overview_started_anew(port: u16, root: &Path) {
    let since = machine_now(port, root);
    as_root(
        port,
        root,
        &format!("systemctl restart {}", unit("overview")),
    );
    // Served twice: a part connects for its private protocol and for GTK;
    // the second is the one its surface comes on.
    let served = entry_in_the_journal(
        port,
        root,
        since,
        (&[&COMPOSITOR_SHELL_PART_SERVED], OVERVIEW_SERVED),
        Timeout::Answer.duration(),
    );
    entry_in_the_journal(
        port,
        root,
        served + 0.000_001,
        (&[&COMPOSITOR_SHELL_PART_SERVED], OVERVIEW_SERVED),
        Timeout::Answer.duration(),
    );
}

/// Verifies: R21.7. Technique: scenario. Oracle: observation -- the
/// kernel's list of the folders Files' processes watch, and the screen.
///
/// The way into a folder the hardware harness's files-resize takes, ten
/// times (the owner, 2026-12-29: a delay or a lost key "darf auf gar keinen
/// Fall sein"): Super, the folder's name and Return, pressed one after
/// another as fast as QEMU sends keys -- the letters before the overview's
/// first frame, Return before the search service's answer -- and what
/// opened is the folder: Files shows it ([`folder_watched_by_files`]), and
/// the overview has closed. Every second round, the overview's component is
/// started anew first ([`overview_started_anew`]), so that the letters come
/// while its first picture is awaited and are held for it. Before each
/// round every app is stopped and the screen is the background alone -- the
/// overview closed between the rounds ([`super::desktop::every_app_stopped`]).
/// The folder is made once, of [`SEARCHED_FOLDER_FILES`] files, and the
/// search service asked to catch up with it, as it has long before a
/// person types its name.
pub(crate) fn a_folder_typed_after_super_opens_at_return(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    super::desktop::as_ada(
        port,
        key,
        &format!(
            "mkdir ~/{SEARCHED_FOLDER} && for file in $(seq 1 {SEARCHED_FOLDER_FILES}); do \
             : > ~/{SEARCHED_FOLDER}/f$file; done && busctl --user --timeout={}s {}",
            Timeout::Answer.duration().as_secs(),
            super::search::CAUGHT_UP
        ),
        "the folder was not made and taken in by the search",
    );
    // QEMU names a letter's key by the letter.
    let letters: Vec<String> = SEARCHED_FOLDER.chars().map(String::from).collect();
    let typed: Vec<&str> = std::iter::once("meta_l")
        .chain(letters.iter().map(String::as_str))
        .chain(std::iter::once("ret"))
        .collect();
    for round in 1..=SEARCH_ROUNDS {
        let _ = super::desktop::every_app_stopped(machine, port, key);
        let anew = round % 2 == 0;
        if anew {
            overview_started_anew(port, root);
        }
        let what = format!("round {round} of {SEARCH_ROUNDS}");
        let pressed = machine_now(port, root);
        machine
            .press(&typed)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let watched = super::desktop::as_ada_until(
            port,
            key,
            &folder_watched_by_files(),
            &format!("{what}: Files does not show ~/{SEARCHED_FOLDER}"),
            |said| said.contains("watched by "),
        );
        super::desktop::first_screen_that(
            machine,
            &format!(
                "{what}: {}",
                super::desktop_overview::desktop_shown_criterion()
            ),
            super::desktop_overview::desktop_shown,
        );
        let said = opening_said(port, root, (pressed, &what));
        println!(
            "{READ} {what}{}: {said}; Files {}",
            if anew {
                ", the overview's component started anew"
            } else {
                ""
            },
            watched.trim()
        );
        assert!(
            said == OPENED_READY || (anew && said.starts_with(OPENED_AWAITED)),
            "{what}: {said}"
        );
    }
    let _ = super::desktop::every_app_stopped(machine, port, key);
    super::desktop::as_ada(
        port,
        key,
        &format!("rm -r ~/{SEARCHED_FOLDER}"),
        "the folder was not removed",
    );
}

/// How long [`a_minute_at_rest`] watches the session at rest: a minute,
/// in which the top bar's clock changes once.
const AT_REST_SECONDS: u32 = 60;

/// Fewer wakes than these in [`AT_REST_SECONDS`] -- ten a second -- tell a
/// process at rest from one that draws: a frame drawn at each of a 60 Hz
/// screen's blanks wakes it 3,600 times in a minute.
const WAKES_AT_REST: u64 = 600;

/// What root's script says of the compositor's process and the overview's
/// component's over [`AT_REST_SECONDS`]: for each, how often its main
/// thread was switched from -- each wake of its loop, voluntary or not --
/// and the clock ticks of processor time all its threads took, two
/// numbers; `- -` for a unit that ran no process, or not the same one
/// throughout.
fn at_rest_script() -> String {
    format!(
        "counts() {{ for pid in $(systemctl show --property=MainPID --value \
         atomos-desktop.service) $(systemctl show --property=MainPID --value {}); do \
           if [ \"$pid\" -gt 0 ] && [ -r /proc/$pid/stat ]; then \
             printf '%s %s %s ' $pid \
               $(awk '/ctxt_switches/ {{ n += $2 }} END {{ print n }}' /proc/$pid/status) \
               $(awk '{{ print $14 + $15 }}' /proc/$pid/stat); \
           else printf '0 - - '; fi; \
         done; }}; \
         before=$(counts); sleep {AT_REST_SECONDS}; after=$(counts); \
         echo \"$before|$after\" | awk -F'|' '{{ split($1, b, \" \"); split($2, a, \" \"); \
           for (i = 1; i <= 4; i += 3) {{ \
             if (b[i] == 0 || b[i] != a[i]) printf \"- - \"; \
             else printf \"%d %d \", a[i + 1] - b[i + 1], a[i + 2] - b[i + 2]; \
           }} print \"\" }}'",
        unit("overview")
    )
}

/// A minute of the session at rest, as [`at_rest_script`] reads it: the
/// compositor's and the overview's component's wakes and processor time,
/// none for a process that was not there throughout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AtRest {
    /// The compositor's main thread's wakes, and its process's clock ticks.
    compositor: Option<(u64, u64)>,
    /// The overview's component's.
    overview: Option<(u64, u64)>,
}

/// [`AT_REST_SECONDS`] of the session at rest, read ([`AtRest`]).
fn a_minute_at_rest(port: u16, root: &Path) -> AtRest {
    let said = as_root(port, root, &at_rest_script());
    let counted: Vec<Option<u64>> = said
        .split_whitespace()
        .map(|count| {
            (count != "-").then(|| {
                count
                    .parse()
                    .unwrap_or_else(|_| panic!("a minute at rest: {said}"))
            })
        })
        .collect();
    match *counted.as_slice() {
        [compositor_woke, compositor_ran, overview_woke, overview_ran] => AtRest {
            compositor: compositor_woke.zip(compositor_ran),
            overview: overview_woke.zip(overview_ran),
        },
        _ => panic!("a minute at rest: {said}"),
    }
}

/// Verifies: R22.29. Technique: scenario. Oracle: observation -- the
/// kernel's count of each process's switches and processor time.
///
/// What the overview held ready costs the session at rest (the review of
/// 2026-12-29: the power figure): a minute with every app stopped, the
/// component held ready since its start and hidden -- its frame callbacks
/// answered though nobody sees it (R22.29) --, and a minute with it
/// stopped, as the session was before it was held ready until the first
/// Super. Held ready, it wakes fewer than [`WAKES_AT_REST`] times, and the
/// compositor fewer than that more than without it: neither draws for
/// it. The figures are printed (measurement 0193). The component is
/// started again last, and waited for held ready.
pub(crate) fn the_overview_held_ready_costs_nothing_at_rest(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let _ = super::desktop::every_app_stopped(machine, port, key);
    let held = a_minute_at_rest(port, root);
    stopped_and_held(port, root, "overview");
    let without = a_minute_at_rest(port, root);
    let started = machine_now(port, root);
    released_and_started(port, root, "overview");
    let served = entry_in_the_journal(
        port,
        root,
        started,
        (&[&COMPOSITOR_SHELL_PART_SERVED], OVERVIEW_SERVED),
        Timeout::Answer.duration(),
    );
    entry_in_the_journal(
        port,
        root,
        served,
        (&[&COMPOSITOR_OVERVIEW_READY], HELD_READY),
        Timeout::Boot.duration(),
    );
    println!(
        "{READ} {AT_REST_SECONDS} s at rest, (wakes, clock ticks): the overview's component held \
         ready {held:?}; stopped {without:?}"
    );
    let (Some(compositor_held), Some(compositor_without), Some(overview), None) = (
        held.compositor,
        without.compositor,
        held.overview,
        without.overview,
    ) else {
        panic!("not each process read as it was: held ready {held:?}, stopped {without:?}")
    };
    assert!(
        overview.0 < WAKES_AT_REST && compositor_held.0 < compositor_without.0 + WAKES_AT_REST,
        "held ready {held:?}, stopped {without:?}"
    );
}

/// A new session's components: each running again, started anew by the
/// session's start -- which systemd counts afresh, so that the first
/// restart of the new session's panel is its first, scheduled after
/// 100 ms again.
pub(crate) fn a_new_session_starts_every_component_afresh(port: u16, root: &Path, before: u32) {
    for part in atomos_programs::SHELL_PARTS {
        let unit = unit(part);
        let state = property(port, root, &unit, "ActiveState");
        let restarts = property(port, root, &unit, "NRestarts");
        println!("{READ} the new session's {unit}: {state}, {restarts} restart(s) counted");
        assert_eq!(state, "active", "{unit}");
        assert_eq!(restarts, "0", "{unit}: the count was not begun afresh");
    }
    let back = killed_and_back(port, root);
    println!(
        "{READ} the new session's panel killed: restart {} (the session before: {before})",
        back.restarts
    );
    assert_eq!(back.restarts, 1);
}

/// What the drawing unit writes on a machine that draws in software, as
/// the test's does -- bochs-drm's card, with no render node: the
/// compositor's `drawing::SOFTWARE`, which its own tests hold.
const DRAWN_IN_SOFTWARE: &str = "GALLIUM_DRIVER=softpipe\nGSK_RENDERER=cairo\n";

/// The variables of `unit`'s main process that say what it draws with.
fn renderer_variables(port: u16, root: &Path, unit: &str) -> String {
    as_root(
        port,
        root,
        &format!(
            "tr '\\0' '\\n' < /proc/$(systemctl show --property=MainPID --value {unit})/environ \
             | grep -E '^(GALLIUM_DRIVER|GSK_RENDERER)=' | sort"
        ),
    )
}

/// The drawing unit (the coordinator's ruling of 2026-12-24) runs again
/// when the session's unit restarts by itself, not only when somebody
/// restarts it: the compositor killed, the session's `Restart=` starts it
/// again directly (`RestartMode=direct`), and that start job runs the
/// exited drawing unit anew -- a new invocation, whose word is said before
/// the new compositor's of what it draws with -- and the panel is served
/// again. Its file is the software environment, read by systemd into the
/// compositor and each of the shell's parts, and nothing else.
pub(crate) fn the_drawing_unit_runs_again_as_the_session_restarts_by_itself(
    port: u16,
    root: &Path,
) {
    use atomos_modules::desktop::{DRAWING, DRAWING_FILE};
    let drawing = format!("{DRAWING}.service");
    let session = "atomos-desktop.service";
    let written = as_root(port, root, &format!("cat {DRAWING_FILE}"));
    assert_eq!(written, DRAWN_IN_SOFTWARE);
    for drawn in std::iter::once(session.to_owned())
        .chain(atomos_programs::SHELL_PARTS.iter().map(|part| unit(part)))
    {
        let variables = renderer_variables(port, root, &drawn);
        println!("{READ} {drawn} draws with:\n{variables}");
        assert_eq!(variables, DRAWN_IN_SOFTWARE, "{drawn}");
    }
    let before = property(port, root, &drawing, "InvocationID");
    let pid = property(port, root, session, "MainPID");
    let now = as_root(port, root, "date +%s.%N");
    let since: f64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"));
    as_root(
        port,
        root,
        &format!("systemctl kill --signal=SIGKILL --kill-whom=main {session}"),
    );
    let ended = said_in_the_journal(
        port,
        root,
        since,
        &format!("{session}: Main process exited, code=killed, status=9/KILL"),
        Timeout::Answer.duration(),
    );
    let found = entry_in_the_journal(
        port,
        root,
        ended,
        (&[&COMPOSITOR_DRAWING_DECIDED], ""),
        Timeout::Start.duration(),
    );
    let drawn = entry_in_the_journal(
        port,
        root,
        found,
        (
            &[&COMPOSITOR_DRAWS_ON_THE_GPU, &COMPOSITOR_DRAWS_IN_SOFTWARE],
            "",
        ),
        Timeout::Start.duration(),
    );
    entry_in_the_journal(
        port,
        root,
        drawn,
        (&[&COMPOSITOR_SHELL_PART_SERVED], PANEL_SERVED),
        Timeout::Start.duration(),
    );
    let after = property(port, root, &drawing, "InvocationID");
    let result = property(port, root, &drawing, "Result");
    let again = property(port, root, session, "MainPID");
    println!(
        "{READ} the compositor {pid} killed: {drawing} ran again ({before} -> {after}, {result}) \
         {:.3} s after its end, the compositor {again} drawing {:.3} s after",
        found - ended,
        drawn - ended
    );
    assert!(
        !before.is_empty() && !after.is_empty(),
        "{before:?} {after:?}"
    );
    assert_ne!(before, after, "{drawing} did not run again");
    assert_eq!(result, "success");
    assert_ne!(pid, again, "the compositor was not started again");
    assert_eq!(renderer_variables(port, root, session), DRAWN_IN_SOFTWARE);
}

/// A compositor whose loop stands still is found by systemd's watchdog
/// (archreview-r73 R73-22): the session's compositor stopped (`SIGSTOP`)
/// tells systemd nothing more, and systemd says its watchdog's timeout --
/// at the time the unit names (`WatchdogSec=`,
/// `atomos_config::schema::desktop::COMPOSITOR_WATCHDOG`), the kiosk's
/// compositor's too --, ends the run as the watchdog's failure, and the
/// unit's own `Restart=` schedules its restart, counted. What comes of
/// the restart is not asked here: what the session does after a crash
/// waits for the owner's answer on one restart form for the whole
/// session (nick-bericht M2). A wait of liveness alone, the watchdog's
/// time and [`Timeout::Answer`]: how soon systemd's timer fires is
/// systemd's, not a loaded build machine's to judge.
pub(crate) fn a_stalled_compositor_is_found_by_its_watchdog(port: u16, root: &Path) {
    use atomos_config::schema::desktop::{COMPOSITOR_WATCHDOG, SESSION};
    let session = format!("{SESSION}.service");
    assert_eq!(
        property(port, root, &session, "WatchdogUSec"),
        COMPOSITOR_WATCHDOG
    );
    let pid = property(port, root, &session, "MainPID");
    let restarts = property(port, root, &session, "NRestarts");
    let restarts: u32 = restarts
        .parse()
        .unwrap_or_else(|_| panic!("NRestarts of {session}: {restarts}"));
    let now = as_root(port, root, &format!("date +%s.%N && kill -STOP {pid}"));
    let since: f64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"));
    let watched: u64 = COMPOSITOR_WATCHDOG
        .strip_suffix('s')
        .and_then(|seconds| seconds.parse().ok())
        .unwrap_or_else(|| panic!("the watchdog's time in seconds: {COMPOSITOR_WATCHDOG}"));
    let within = Duration::from_secs(watched) + Timeout::Answer.duration();
    let timed_out = said_in_the_journal(
        port,
        root,
        since,
        &format!("{session}: Watchdog timeout (limit {COMPOSITOR_WATCHDOG})!"),
        within,
    );
    let failed = said_in_the_journal(
        port,
        root,
        timed_out,
        &format!("{session}: Failed with result 'watchdog'"),
        Timeout::Answer.duration(),
    );
    // The very restart counted: the one after the restarts before it,
    // read in systemd's own line, never from a later look a further
    // restart could have moved.
    let counted = restarts + 1;
    let scheduled = said_in_the_journal(
        port,
        root,
        failed,
        &format!("{session}: Scheduled restart job, restart counter is at {counted}."),
        Timeout::Answer.duration(),
    );
    println!(
        "{READ} the compositor {pid} stopped: systemd's watchdog timed out {:.3} s after, the \
         run failed {:.3} s after that, its restart {counted} scheduled {:.3} s after its \
         failure",
        timed_out - since,
        failed - timed_out,
        scheduled - failed
    );
}

/// The runtime drop-in that makes a part fail at every start: it starts the
/// program with a role it refuses, which ends it with status 1 at once.
const FAILING: &str = "50-failing.conf";

/// A drawing unit that fails -- a GPU's driver that crashes or hangs as the
/// unit makes its renderer -- gives the screen to the consoles (decision
/// 0269), never leaves the firmware's logo standing: the session's start
/// job fails by dependency, which systemd answers with the session's own
/// `OnFailure=` (src/core/job.c, `job_finish_and_invalidate`), read here
/// from its journal line, and that starts the consoles' unit; the
/// compositor never runs. Here the unit's program is made to fail as
/// the session is started anew after it failed for good
/// ([`super::desktop::a_session_that_cannot_start_gives_the_screen_to_the_consoles`]):
/// the compositor's own program asked to write its file where no directory
/// is, which ends it with status 1.
pub(crate) fn a_drawing_unit_that_fails_gives_the_screen_to_the_consoles(
    machine: &Machine,
    port: u16,
    root: &Path,
) {
    use atomos_modules::desktop::DRAWING;
    let drawing = format!("{DRAWING}.service");
    let session = "atomos-desktop.service";
    let consoles = "atomos-consoles.service";
    let path = format!("/run/systemd/system/{drawing}.d");
    let ran = |port, root| -> u64 {
        let at = property(port, root, consoles, "ExecMainExitTimestampMonotonic");
        at.parse()
            .unwrap_or_else(|_| panic!("ExecMainExitTimestampMonotonic of {consoles}: {at}"))
    };
    let before = ran(port, root);
    let now = as_root(
        port,
        root,
        &format!(
            "mkdir -p {path} && printf '[Service]\\nExecStart=\\nExecStart={} --drawing \
             /nonexistent/atomos-drawing/drawing.env\\n' > {path}/{FAILING} && systemctl \
             daemon-reload && systemctl reset-failed {session} && date +%s.%N && systemctl \
             start --no-block {session}",
            atomos_programs::COMPOSITOR.path
        ),
    );
    let since: f64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"));
    let failed = said_in_the_journal(
        port,
        root,
        since,
        &format!("{drawing}: Failed with result 'exit-code'"),
        Timeout::Start.duration(),
    );
    let answered = said_in_the_journal(
        port,
        root,
        failed,
        &format!("{session}: Triggering OnFailure= dependencies."),
        Timeout::Start.duration(),
    );
    let finished = said_in_the_journal(
        port,
        root,
        answered,
        &format!("Finished {consoles}"),
        Timeout::Start.duration(),
    );
    let after = ran(port, root);
    let state = property(port, root, session, "ActiveState");
    let compositor = property(port, root, session, "MainPID");
    let result = property(port, root, &drawing, "Result");
    let put_back = property(port, root, consoles, "Result");
    println!(
        "{READ} {drawing} failed ({result}): {consoles} ran {:.3} s after ({put_back}, \
         {before} -> {after}); {session} {state}, its main process {compositor}",
        finished - failed
    );
    assert_eq!(result, "exit-code");
    assert_eq!(put_back, "success");
    assert!(
        after > before,
        "{consoles} did not run again: {before} -> {after}"
    );
    assert!(
        state != "active" && compositor == "0",
        "the compositor ran: {session} {state}, {compositor}"
    );
    let screen = machine
        .screen()
        .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
    let console = screen.share_of([0, 0, 0], 0);
    assert!(
        console > 0.5,
        "the screen shows no console: {console:.3} of it black, the commonest colour {:?}",
        screen.commonest()
    );
    as_root(
        port,
        root,
        &format!("rm -r {path} && systemctl daemon-reload"),
    );
}

/// What the drawing unit's entry that it lets go of the render node
/// ([`COMPOSITOR_RENDER_NODE_RELEASED`]) names where the compositor's open
/// of the card let it go (`atomos_compositor::drawing::let_go`): the card.
const LET_GO: &str = "/dev/dri/card0 is open";

/// The drawing unit holds the render node it opened until the compositor
/// has the card -- its exit before that would be the device's last close,
/// at which the kernel puts its console's picture on the screen -- and its
/// hold ends one of two ways, both held here on a machine whose GPU has a
/// render node: at the compositor's open of the card, said in its journal
/// as the session, stopped and started anew, came up, the unit then exited
/// with success; and at
/// systemd's stop once nothing needs it, started while the session's
/// compositor already has the card, so that no open ends its hold, and the
/// session then stopped for good. Its stop is the last close: the screen
/// shows the console's picture again, never the session's last frame.
pub(crate) fn the_drawing_unit_lets_go_at_the_card_s_open_or_at_its_stop(
    machine: &Machine,
    port: u16,
    root: &Path,
) {
    use atomos_modules::desktop::DRAWING;
    let drawing = format!("{DRAWING}.service");
    let session = "atomos-desktop.service";
    // The session stopped and started anew, its compositor with the card,
    // so that its drawing unit starts with it and lets go at that open --
    // the steps before stopped the session, and systemd starts it again
    // when it will: a start of the session once it is up again starts the
    // drawing unit alone, which then holds, as below.
    let started = as_root(
        port,
        root,
        &format!("systemctl stop {session} && date +%s.%N && systemctl start {session}"),
    );
    let opened = entry_in_the_journal(
        port,
        root,
        started
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("the machine's time: {started}")),
        (&[&COMPOSITOR_RENDER_NODE_RELEASED], LET_GO),
        Timeout::Start.duration(),
    );
    let (state, result) = (
        property(port, root, &drawing, "ActiveState"),
        property(port, root, &drawing, "Result"),
    );
    println!("{READ} {drawing} let go at the card's open ({opened:.3}): {state}, {result}");
    assert_eq!((state.as_str(), result.as_str()), ("inactive", "success"));
    // Started again with the card already the compositor's: it holds, as
    // the session that requires it is up.
    let now = as_root(
        port,
        root,
        &format!("date +%s.%N && systemctl start {drawing}"),
    );
    let since: f64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"));
    let holding = property(port, root, &drawing, "ActiveState");
    assert_eq!(holding, "active", "{drawing} does not hold the node");
    // What it holds then: its process, idle on its watch, and the node.
    let memory = property(port, root, &drawing, "MemoryCurrent");
    as_root(port, root, &format!("systemctl stop {session}"));
    // systemd stops it once its session's stop leaves nothing that needs
    // it, which systemd 257 says only as the stop itself.
    let ended = said_in_the_journal(
        port,
        root,
        since,
        &format!("Stopped {session}"),
        Timeout::Start.duration(),
    );
    let stopped = said_in_the_journal(
        port,
        root,
        ended,
        &format!("Stopping {drawing}"),
        Timeout::Start.duration(),
    );
    let gone = said_in_the_journal(
        port,
        root,
        stopped,
        &format!("Stopped {drawing}"),
        Timeout::Start.duration(),
    );
    let written = as_root(
        port,
        root,
        &format!(
            "{} || true",
            entries::command(&format!("-b --since=@{since:.6} -u {drawing}"), &[])
        ),
    );
    let let_go = entries::texts(&written, &[&COMPOSITOR_RENDER_NODE_RELEASED])
        .iter()
        .filter(|text| text.contains(LET_GO))
        .count()
        .to_string();
    let screen = machine
        .screen()
        .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
    let console = screen.share_of([0, 0, 0], 0);
    println!(
        "{READ} {drawing} held while needed ({memory} bytes), stopped {:.3} s after its \
         session, gone {:.3} s later: {} open(s) let it go; the screen {console:.3} black",
        stopped - ended,
        gone - stopped,
        let_go.trim()
    );
    assert_eq!(let_go.trim(), "0", "an open of the card let it go");
    assert_eq!(property(port, root, &drawing, "ActiveState"), "inactive");
    assert!(
        console > 0.5,
        "the screen shows no console once the session ended for good: {console:.3} of it \
         black, the commonest colour {:?}",
        screen.commonest()
    );
}

/// The starts of `unit` that ended with status 1 from `since` on, by the
/// times of its unit's word of each ([`said_from`]).
fn failures(port: u16, root: &Path, unit: &str, since: f64) -> Vec<f64> {
    as_root(
        port,
        root,
        &format!("journalctl --no-pager --quiet -b -o short-unix --since=@{since:.6} -u {unit}"),
    )
    .lines()
    .filter_map(|line| said_from(line, since, FAILED_AT_ONCE))
    .collect()
}

/// systemd's word of a start of a part that exited with status 1.
const FAILED_AT_ONCE: &str = "Main process exited, code=exited, status=1/FAILURE";

/// A part that fails at once at every start, while the compositor serves:
/// started again at a bounded pace -- the waits between its starts growing
/// to the longest, never shorter than the first, never given up --, each
/// end counted (`NRestarts`) and said by its unit, and running again once
/// it no longer fails: the switcher's, as Alt+Tab's list waits for it.
pub(crate) fn a_part_that_fails_at_every_start_comes_back_at_a_bounded_pace(
    port: u16,
    root: &Path,
) {
    let unit = unit("switcher");
    let path = format!("/run/systemd/system/{unit}.d");
    let before: u32 = property(port, root, &unit, "NRestarts")
        .parse()
        .unwrap_or_else(|_| panic!("NRestarts of {unit}"));
    let now = as_root(port, root, "date +%s.%N");
    let since: f64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {now}"));
    as_root(
        port,
        root,
        &format!(
            "mkdir -p {path} && printf '[Service]\\nExecStart=\\nExecStart={} refused\\n' \
             > {path}/{FAILING} && systemctl daemon-reload && systemctl kill \
             --signal=SIGKILL --kill-whom=main {unit}",
            atomos_programs::SHELL.path
        ),
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "the subject is a while: the part fails at every start for 20 s, and its unit's starts within that span are counted and their gaps measured"
    )]
    std::thread::sleep(Duration::from_secs(20));
    let failed = failures(port, root, &unit, since);
    let counted: u32 = property(port, root, &unit, "NRestarts")
        .parse()
        .unwrap_or_else(|_| panic!("NRestarts of {unit}"));
    let gaps: Vec<f64> = failed.windows(2).map(|pair| pair[1] - pair[0]).collect();
    let shown: Vec<String> = gaps.iter().map(|gap| format!("{gap:.3}")).collect();
    let scheduled = as_root(
        port,
        root,
        &format!(
            "journalctl --no-pager --quiet -b -o cat --since=@{since:.6} -u {unit} \
             --grep='restart counter is at'"
        ),
    );
    println!(
        "{READ} {unit} failing at every start for 20 s: {} failures, {before} -> \
         {counted} restarts counted, between them (s): {}\n{scheduled}",
        failed.len(),
        shown.join(", ")
    );
    // Some eight starts in 20 s: 0.1, 0.2, 0.4, 0.7, 1.4, 2.6 and 5 s apart,
    // and each start's own time.
    assert!(failed.len() >= 6, "it was not started again: {failed:?}");
    assert!(
        counted >= before + u32::try_from(failed.len()).unwrap_or(u32::MAX) - 1,
        "its ends were not counted: {before} -> {counted}"
    );
    assert!(
        scheduled.lines().count() >= failed.len() - 1,
        "its unit did not say each restart:\n{scheduled}"
    );
    assert!(
        gaps.iter()
            .all(|gap| *gap > 0.09 && *gap < LONGEST_WAIT + START_MARGIN),
        "its starts were not paced: {shown:?}"
    );
    assert!(
        gaps.last().is_some_and(|last| *last > LONGEST_WAIT / 2.0),
        "its waits did not grow: {shown:?}"
    );
    the_journal_holds_a_day_of_it(port, root, &unit, since, failed.len());
    // It no longer fails: its unit starts it again within its longest wait,
    // and it runs on.
    let mended = as_root(
        port,
        root,
        &format!("rm -r {path} && systemctl daemon-reload && date +%s.%N"),
    );
    let mended: f64 = mended
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("the machine's time: {mended}"));
    // The first start begun after the mend, never one begun before it: a
    // start the unit began as the mend's reload came runs the failing
    // command still, and its `Started` may follow the mend's time -- begun
    // at 341.598 s, the reload at 341.611 s, started at 341.857 s and failed
    // again (2026-12-26). A start begun once the reload is done runs the
    // mended unit.
    let within = Duration::from_secs_f64(LONGEST_WAIT + START_MARGIN) * 2;
    let begun = said_in_the_journal(port, root, mended, &format!("Starting {unit}"), within);
    let started = said_in_the_journal(port, root, begun, &format!("Started {unit}"), within);
    let restarts = property(port, root, &unit, "NRestarts");
    #[expect(
        clippy::disallowed_methods,
        reason = "the part's run, the case's subject: that it runs on and is not started again is read after a span, and no event says that nothing ends"
    )]
    std::thread::sleep(Duration::from_secs(2));
    let state = property(port, root, &unit, "SubState");
    let running = property(port, root, &unit, "NRestarts");
    println!(
        "{READ} {unit} started again {:.2} s after it was mended, {state} 2 s later, \
         {restarts} -> {running} restarts counted",
        started - mended
    );
    assert!(
        state == "running" && running == restarts,
        "{unit} did not run on: {state}, {restarts} -> {running} restarts"
    );
}

/// The most lines a part says of its own as it fails at once at a start:
/// what failed, and nothing more.
const OWN_LINES: u64 = 2;

/// The starts of a part failing at the longest wait in a day: one in 5 s.
const A_DAY_OF_FAILURES: u64 = 24 * 60 * 60 / 5;

/// The bytes `size` says -- journald's `4.0G`, `512.0M`, `8.0K` or plain
/// bytes -- where it says some.
fn bytes(size: &str) -> Option<u64> {
    let (number, unit) = size.split_at(size.find(|c: char| c.is_ascii_alphabetic())?);
    let number: f64 = number.parse().ok()?;
    let scale = match unit {
        "B" => 1.0,
        "K" => 1024.0,
        "M" => 1024.0 * 1024.0,
        "G" => 1024.0 * 1024.0 * 1024.0,
        "T" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a size journald said, far below 2^52 and never negative"
    )]
    let bytes = (number * scale) as u64;
    Some(bytes)
}

/// What a part failing at every start costs the journal, read, and what
/// of it is the part's own: the entries of its failures watched -- every
/// entry of the part's unit, of systemd's about it and of the compositor's
/// in their span, exported whole, which is more than journald stores -- a
/// failure's share of them, a day's at the longest wait, and the hours
/// until it fills what journald said it keeps (its `max` at the start),
/// printed: a part that fails all day pushes the oldest entries out
/// (the coordinator's ruling of 2026-12-23 22:15, its second condition; reported by
/// 04-restartloops). Held: each failure says what failed in at most
/// [`OWN_LINES`] lines of the part's own, and no core is kept anywhere
/// (`kernel.core_pattern`, the hardening's).
fn the_journal_holds_a_day_of_it(port: u16, root: &Path, unit: &str, since: f64, failed: usize) {
    let counted = as_root(
        port,
        root,
        &format!(
            "journalctl --no-pager -b -o export --since=@{since:.6} _SYSTEMD_UNIT={unit} + \
             UNIT={unit} + _PID=$(systemctl show --property=MainPID --value \
             atomos-desktop.service) | wc -c; journalctl --no-pager -b -o cat \
             --since=@{since:.6} _SYSTEMD_UNIT={unit} + UNIT={unit} + _PID=$(systemctl show \
             --property=MainPID --value atomos-desktop.service) | wc -l; journalctl --no-pager \
             -b -o cat --since=@{since:.6} _SYSTEMD_UNIT={unit} | wc -l"
        ),
    );
    let numbers: Vec<u64> = counted
        .lines()
        .filter_map(|line| line.trim().parse().ok())
        .collect();
    let [exported, entries, own] = numbers[..] else {
        panic!("the journal's counts: {counted}");
    };
    let failures = u64::try_from(failed.max(1)).unwrap_or(1);
    let each = exported / failures;
    let day = each * A_DAY_OF_FAILURES;
    let kept = as_root(
        port,
        root,
        "journalctl --no-pager -b -o cat -u systemd-journald --grep=' max ' | tail -n 1; \
         cat /proc/sys/kernel/core_pattern",
    );
    let most = kept
        .lines()
        .next()
        .and_then(|line| line.split(" max ").nth(1))
        .and_then(|rest| rest.split(',').next())
        .and_then(bytes)
        .unwrap_or_else(|| panic!("journald did not say what it keeps: {kept}"));
    #[expect(
        clippy::cast_precision_loss,
        reason = "sizes of the journal, far below 2^52"
    )]
    let hours = most as f64 / (each.max(1) as f64 * 720.0);
    println!(
        "{READ} {failed} failures of {unit}: {entries} entries, {own} of its own, {exported} \
         bytes exported; a failure {each} bytes at most, a day of them at 5 s {day} bytes, \
         the journal's {most} bytes filled in {hours:.1} h; journald and the kernel say:\n{kept}"
    );
    assert!(
        own <= OWN_LINES * failures,
        "{unit} said {own} lines of its own in {failed} failures"
    );
    assert_eq!(kept.lines().nth(1), Some("|/bin/false"), "{kept}");
}

#[test]
fn each_answer_of_the_session_manager_shows_its_entry_as_gnome_session_numbers_it() {
    // Requirement: M22.377. Technique: partition of dbus-send's replies.
    // Oracle: gnome-session main's ActionAvailability (0 unavailable, 1
    // blocked, 2 challenge, 3 available) and the D-Bus Specification's
    // errors.
    let reply = |number: u32| {
        format!(
            "method return time=1.0 sender=:1.4 -> destination=:1.9 serial=7 reply_serial=2\n   uint32 {number}"
        )
    };
    assert_eq!(shown_for(&reply(0)), ("hidden", true));
    for offered in [1, 2, 3] {
        assert_eq!(shown_for(&reply(offered)), ("offered", true));
    }
    assert_eq!(
        shown_for("Error org.freedesktop.DBus.Error.AccessDenied: Permission denied"),
        (NOT_ALLOWED, true)
    );
    assert_eq!(
        shown_for(
            "Error org.freedesktop.DBus.Error.UnknownMethod: the session manager serves the inhibitions alone"
        ),
        ("hidden", false)
    );
    assert_eq!(
        shown_for("Error org.gnome.SessionManager.GeneralError: logind did not answer"),
        (NOT_ANSWERED, true)
    );
    // The other errors of a method not served, a former shape's answer,
    // and a session manager not reached.
    for unserved in ["UnknownInterface", "UnknownObject"] {
        assert_eq!(
            shown_for(&format!(
                "Error org.freedesktop.DBus.Error.{unserved}: not served"
            )),
            ("hidden", false)
        );
    }
    assert_eq!(
        shown_for("method return time=1.0\n   boolean true"),
        ("hidden", false)
    );
    for unreached in ["ServiceUnknown", "NameHasNoOwner", "NoReply", "Timeout"] {
        assert_eq!(
            shown_for(&format!(
                "Error org.freedesktop.DBus.Error.{unreached}: not reached"
            )),
            ("unreached", false)
        );
    }
}

#[test]
fn the_session_manager_passes_on_logind_s_word_as_gnome_session_reads_it() {
    // Requirement: M22.377. Technique: partition of logind's words and
    // errors. Oracle: gnome-session main's `can_take_action`
    // (gsm-systemd.c) and logind's words (org.freedesktop.login1(5)).
    let said = |word: &str| format!("method return time=1.0 serial=7\n   string \"{word}\"\n");
    assert_eq!(passed_on(&said("yes")), "uint32 3");
    for challenged in ["challenge", "inhibited"] {
        assert_eq!(passed_on(&said(challenged)), "uint32 2");
    }
    for blocked in ["inhibitor-blocked", "challenge-inhibitor-blocked"] {
        assert_eq!(passed_on(&said(blocked)), "uint32 1");
    }
    for refused in ["no", "na", "a word logind may add"] {
        assert_eq!(passed_on(&said(refused)), "uint32 0");
    }
    // logind's refusal, as logind says it to a person where no polkit
    // answers, is passed on as it is.
    let refusal = "Error org.freedesktop.DBus.Error.AccessDenied: Permission denied";
    assert_eq!(passed_on(&format!("{refusal}\n")), refusal);
    assert_eq!(
        answer_line("method return time=1.0\n   uint32 2\n"),
        "uint32 2"
    );
    assert_eq!(answer_line("no answer at all"), "");
}

#[test]
fn a_journal_line_counts_from_the_time_it_was_said_not_from_when_journald_received_it() {
    // The switcher's lines as `journalctl -o short-unix
    // --since=@1798204140.566000` prints them after its mend (the capture
    // of 2026-12-25, its times set on that day): the `Started` of the start
    // begun before the mend, said 3 ms before `since` and received after
    // it, and the start after its longest wait.
    let since = 1_798_204_140.566;
    let started = "Started atomos-shell-switcher.service";
    let said = [
        format!("1798204140.563069 atomos systemd[1]: {started} - The desktop shell."),
        format!(
            "1798204140.581815 atomos systemd[1]: atomos-shell-switcher.service: {FAILED_AT_ONCE}"
        ),
        "1798204145.690722 atomos systemd[1]: atomos-shell-switcher.service: Scheduled restart \
         job, restart counter is at 11."
            .to_owned(),
        format!("1798204145.761088 atomos systemd[1]: {started} - The desktop shell."),
    ];
    assert_eq!(
        said.iter().find_map(|line| said_from(line, since, started)),
        Some(1_798_204_145.761_088),
        "the first start said after the mend"
    );
    // Said before `since`, at it and after it.
    assert_eq!(said_from(&said[0], since, started), None);
    let at = format!("1798204140.566000 atomos systemd[1]: {started} - The desktop shell.");
    assert_eq!(said_from(&at, since, started), Some(since));
    assert_eq!(
        said_from(&said[1], since, FAILED_AT_ONCE),
        Some(1_798_204_140.581_815)
    );
    // Other words, and a line of journalctl's own without a time.
    assert_eq!(said_from(&said[2], since, started), None);
    assert_eq!(said_from("-- No entries --", 0.0, "entries"), None);
}
