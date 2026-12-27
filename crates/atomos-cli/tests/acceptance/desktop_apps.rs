// SPDX-License-Identifier: Apache-2.0

//! The apps of a desktop session as its person uses them (roadmap M12.1):
//! a window gone with its ended process, an alarm that opens the Clocks, a
//! file opened from Files in its app, a folder's action in the console, and
//! Chromium keeping its app's identity. Apart from the session's start and
//! its pictures ([`super::desktop`]), whose helpers they use.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_palette::BACKGROUND;
use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::timeout::Timeout;

use super::alarms::CALL;
use super::booted::tail;
use super::desktop::{
    BAR_HEIGHT, as_ada, as_ada_until, below_the_bar, every_app_stopped, first_screen_that,
    held_to_reference, settled, timeless,
};
use super::desktop_overview::{course, watched};

/// The app whose window [`an_ended_app_leaves_no_picture`] ends.
const ENDED_APP: &str = "de.ts13.atomos.Calculator";

/// An app's window leaves the screen once its process ends
/// (REQ-COMPOSITOR-2, roadmap M22.320): the Calculator, alone on the still
/// screen, is stopped first -- `SIGSTOP` to every process of its unit, its
/// connection to the compositor still open -- and its window stays,
/// unchanged, while the screen is looked at for `STILL_FOR` ([`super::desktop`]): the breaker,
/// which shows that a picture still there is seen to stay. Then the unit's
/// processes are killed (`SIGKILL`), and the screen, taken as often as QEMU
/// answers, shows the background it showed before the app within
/// [`Timeout::Answer`], a liveness bound; a window still there then is said
/// with how often the unit, which starts its app again two seconds after it
/// ended, had started it before the kill and says it has now, so that the
/// app started again is not taken for the old picture. The time from the
/// kill to the first such picture is printed with each picture's time and
/// the share of the screen still the app's, for the reader of the run and
/// judged by nothing: the compositor's frames on a build VM's software
/// rasteriser take up to a second or more, and this test shares its machine
/// -- a person's wait is measured on a quiet machine (CONTRIBUTING.md §5d
/// rule 45), which no measurement has done for this yet. That the picture
/// goes with the first frame after the end is the compositor's tests'
/// (`tests/ended.rs`). The unit, which starts its app again on its own, is
/// stopped at the end.
pub(crate) fn an_ended_app_leaves_no_picture(machine: &Machine, port: u16, key: &Path) {
    let empty = every_app_stopped(machine, port, key);
    let unit = format!("app-{ENDED_APP}.service");
    as_ada(
        port,
        key,
        &format!("systemctl --user start {unit}"),
        &format!("{ENDED_APP} could not be started"),
    );
    let _drawn = first_screen_that(machine, ENDED_APP, |shown| {
        shown.share_of(BACKGROUND, 2) < 0.95
    });
    let shown = settled(machine, ENDED_APP);
    as_ada(
        port,
        key,
        &format!("systemctl --user kill --signal=SIGSTOP {unit}"),
        &format!("{ENDED_APP} could not be stopped"),
    );
    let stopped = settled(machine, "the app stopped");
    // Each picture without the bar's clock, which a minute may turn
    // between two of them ([`timeless`]).
    assert_eq!(
        timeless(&stopped).differing(&timeless(&shown), 0),
        Some(0),
        "{ENDED_APP}'s window changed while its process was stopped and its connection open"
    );
    let killed = Instant::now();
    // How often its unit started it again before, read in the kill's own
    // login: what a window seen after the kill is told against.
    let before = as_ada(
        port,
        key,
        &format!(
            "systemctl --user show -p NRestarts --value {unit}; \
             systemctl --user kill --signal=SIGKILL {unit}"
        ),
        &format!("{ENDED_APP} could not be killed"),
    );
    let sent = killed.elapsed();
    let restarts_before = before.lines().next().unwrap_or_default().trim().to_owned();
    let unchanged = timeless(&empty);
    let (taken, gone) = watched(machine, &empty, killed, Timeout::Answer.duration(), |now| {
        timeless(now).differing(&unchanged, 2) == Some(0)
    });
    let at = taken.last().map_or(Duration::ZERO, |(at, _)| *at);
    let seen = if gone {
        "gone from the screen"
    } else {
        "still on the screen"
    };
    println!(
        "an ended app's window: {seen} {}ms after its kill was asked ({}ms until the \
         machine's systemctl returned); the screen's share still the app's: {}",
        at.as_millis(),
        sent.as_millis(),
        course(&taken)
    );
    if !gone {
        // Its unit starts the app again two seconds after it ended
        // (`Restart=always`): a window on the screen may be the new one's.
        let restarted = as_ada(
            port,
            key,
            &format!("systemctl --user show -p NRestarts -p ActiveEnterTimestamp {unit}"),
            &format!("{ENDED_APP}'s unit could not be read"),
        );
        panic!(
            "{ENDED_APP}'s window stayed on the screen {:?} after its processes were killed: \
             {}; its unit had been started again {restarts_before} time(s) before the kill, \
             and says now: {}",
            Timeout::Answer.duration(),
            course(&taken),
            restarted.trim().replace('\n', ", ")
        );
    }
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {unit}; systemctl --user reset-failed {unit}"),
        &format!("{ENDED_APP} could not be stopped"),
    );
}

/// An alarm rung while the Clocks are closed opens them, where no
/// notification server runs to show its Stop and Snooze: the stand-in for
/// the notification daemon (M22.12). The alarm, set through the alarm
/// service's interface to ring two minutes on, rings; the bus starts the
/// Clocks for their name by their unit, and their window -- the ringing
/// page -- is on the screen; then the alarm is stopped and taken away.
pub(crate) fn an_alarm_opens_the_clocks(machine: &Machine, port: u16, key: &Path) {
    let clocks = atomos_peer::unit::app_unit(atomos_config::schema::desktop::CLOCKS);
    let state = |what: &str| {
        as_ada(
            port,
            key,
            &format!("systemctl --user is-active '{clocks}' || true"),
            what,
        )
        .trim()
        .to_owned()
    };
    assert_eq!(
        state("the Clocks' state"),
        "inactive",
        "the Clocks are not closed"
    );
    let empty = settled(machine, "no app on the screen");
    assert!(
        below_the_bar(&empty, BAR_HEIGHT).share_of(BACKGROUND, 2) > 0.99,
        "a window is on the screen"
    );
    let id = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0";
    let at = as_ada(port, key, "date -d '+2 min' '+%-H %-M'", "the time read");
    let (hour, minute) = at
        .trim()
        .split_once(' ')
        .unwrap_or_else(|| panic!("an hour and a minute: {at}"));
    as_ada(
        port,
        key,
        &format!(
            "{CALL} SetAlarm 'a{{sv}}' 9 id s {id} name s Tea hour x {hour} minute x {minute} \
             days ax 7 1 2 3 4 5 6 7 state s ready snooze-minutes x 5 ring-minutes x 5 \
             sound s beep-beep"
        ),
        "the alarm could not be set",
    );
    println!("the alarm rings at {hour}:{minute:0>2}");
    let deadline = Instant::now() + Timeout::Boot.duration();
    while state("the Clocks' state") != "active" {
        assert!(
            Instant::now() < deadline,
            "the Clocks were not opened for the ringing alarm:\n{}",
            as_ada(
                port,
                key,
                "journalctl --user -b -q --no-pager -u atomos-clocks-alarms.service || true",
                "the alarm service's journal",
            )
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the Clocks started for the ringing alarm, their unit's state asked over ssh every two seconds; the event it should wait on instead: the unit's start as ada's service manager says it, the JobRemoved signal for it on her session bus, watched by one `busctl --user monitor` over a single ssh session"
        )]
        std::thread::sleep(Duration::from_secs(2));
    }
    let alarms = as_ada(port, key, &format!("{CALL} Get"), "the alarms read");
    assert!(
        alarms.contains("\"ringing\""),
        "opened, and the alarm not ringing: {alarms}"
    );
    let opened = loop {
        let shown = settled(machine, "the Clocks");
        if shown.share_of(BACKGROUND, 2) < 0.95 {
            break shown;
        }
        assert!(
            Instant::now() < deadline,
            "the Clocks drew no window\n{}",
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the Clocks' window drawn, the screen settled again every second until it is not the background; the event it should wait on instead: the display's updates as QEMU sends them -- the framebuffer updates a VNC client of the machine's display is told -- each picture checked as it comes"
        )]
        std::thread::sleep(Duration::from_secs(1));
    };
    println!(
        "the Clocks opened for the ringing alarm: {:.3} of the screen the background",
        opened.share_of(BACKGROUND, 2)
    );
    as_ada(
        port,
        key,
        &format!(
            "{CALL} StopAlarm s {id} && {CALL} RemoveAlarm s {id} && systemctl --user stop '{clocks}'"
        ),
        "the alarm could not be stopped",
    );
}

/// A file opened from Files in its app by D-Bus activation (decisions 0238
/// and 0239): with Files and the Text Editor closed, and a loader variable
/// set in `ada`'s service manager's environment, Files is asked by its own
/// name to show a folder that holds a text file alone, and started by the
/// bus; in its window -- its view given the keyboard as the folder loads --
/// the file is selected and opened, `Ctrl+A` and `Ctrl+O`, as a person
/// opens it, each step held to its reference picture. Files calls the Text
/// Editor's `org.freedesktop.Application.Open`; the bus starts the Text
/// Editor by its own unit, as its file of the session bus names it -- the
/// name's owner runs in that unit, without the loader's variable -- within
/// the 25 s a launcher waits, and the Text Editor shows the file: its
/// session names it, and its window is held to its reference picture -- where
/// the step that passes text between two apps left it, as the compositor
/// gives every window back its place (decision 0361) -- as is the text's own
/// context menu at its first showing, by Shift+F10 (R23.18).
pub(crate) fn a_file_opened_in_files_opens_in_its_app(machine: &Machine, port: u16, key: &Path) {
    const EDITOR: &str = "de.ts13.atomos.TextEditor";
    const FILES: &str = "de.ts13.atomos.Files";
    let editor = atomos_peer::unit::app_unit(EDITOR);
    let files = atomos_peer::unit::app_unit(FILES);
    let uri = "file:///home/ada/Opened/note.txt";
    // Every app stopped, so that the screen shows Files and the Text
    // Editor alone. A library no unit of an app may be made to load: the
    // loader's variables are unset in every app's unit (decision 0239).
    every_app_stopped(machine, port, key);
    as_ada(
        port,
        key,
        "mkdir -p ~/Opened && printf 'Opened from Files\\n' > ~/Opened/note.txt && \
         systemctl --user set-environment LD_PRELOAD=/nonexistent/preloaded.so",
        "the note could not be written",
    );
    let state = as_ada(
        port,
        key,
        &format!("systemctl --user is-active '{editor}' '{files}' || true"),
        "the apps' state",
    );
    assert_eq!(
        state.lines().collect::<Vec<_>>(),
        ["inactive", "inactive"],
        "Files and the Text Editor are not closed"
    );
    // Files, asked by its name to show the folder, started by the bus.
    as_ada(
        port,
        key,
        &format!(
            "busctl --user --timeout={} call {FILES} {} org.freedesktop.Application Open \
             'asa{{sv}}' 1 file:///home/ada/Opened 0",
            Timeout::Start.duration().as_secs(),
            atomos_activation::object_path(FILES)
        ),
        "Files was not asked to show the folder",
    );
    held_to_reference(machine, "files-folder", &[]);
    // The file selected and opened in Files's window, as a person does.
    held_to_reference(machine, "files-selected", &["ctrl", "a"]);
    let asked = Instant::now();
    machine
        .press_together(&["ctrl", "o"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    as_ada_until(
        port,
        key,
        &format!("systemctl --user is-active '{editor}' || true"),
        "Files started no Text Editor",
        |state| state.trim() == "active",
    );
    let answered = asked.elapsed();
    println!(
        "Files opened the note in the Text Editor in {:.1} s, the bus starting it",
        answered.as_secs_f64()
    );
    // A launcher waits GDBus's default 25 s for the answer (decision 0239).
    assert!(
        answered < Duration::from_secs(25),
        "Files would have given up on the Text Editor"
    );
    ran_in_its_unit(port, key, EDITOR, &editor);
    let session = format!("~/.local/share/{EDITOR}/session.json");
    as_ada_until(
        port,
        key,
        &format!("cat {session} 2>/dev/null || true"),
        "the Text Editor's session does not name the note",
        |kept| kept.contains(uri),
    );
    held_to_reference(machine, "text-editor-opened", &[]);
    // The text's own context menu, GTK's, opened by Shift+F10 where the
    // text has the focus: its first showing, which GTK pops up as soon as
    // it makes it, held to its reference picture -- whole, its last item
    // as far above its lower edge as its first below its upper one
    // (R23.18) -- and closed by Escape.
    machine
        .press_together(&["shift", "f10"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    held_to_reference(machine, "text-editor-menu", &[]);
    machine
        .press_together(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user unset-environment LD_PRELOAD && \
             systemctl --user stop '{editor}' '{files}'"
        ),
        "the apps could not be stopped",
    );
    let _ = settled(machine, "the apps gone");
}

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
/// manager's environment -- within the 25 s a launcher waits. The
/// Console's window is held to no picture: its shell does not start in
/// the image before M22.24, and a picture would hold that state.
pub(crate) fn a_folder_s_action_opens_it_in_the_console(machine: &Machine, port: u16, key: &Path) {
    const CONSOLE: &str = "de.ts13.atomos.Console";
    const FILES: &str = "de.ts13.atomos.Files";
    let console = format!("app-{CONSOLE}.service");
    let files = format!("app-{FILES}.service");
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
    for step in [["down"], ["ret"]] {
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
        answered < Duration::from_secs(25),
        "Files would have given up on the Console"
    );
    ran_in_its_unit(port, key, CONSOLE, &console);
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

/// That the name `name` is owned from the app's own unit `unit`, as its
/// file of the session bus has the bus start it, and that the loader's
/// variable the step set in the service manager's environment is not in
/// the app's (decision 0239's baseline).
fn ran_in_its_unit(port: u16, key: &Path, name: &str, unit: &str) {
    let owner = as_ada(
        port,
        key,
        &format!("busctl --user status {name}"),
        "the owner of the name",
    );
    assert!(
        owner.lines().any(|line| line == format!("UserUnit={unit}")),
        "the name is not owned from its unit:\n{owner}"
    );
    // The manager's environment holds the variable, and the app's, read
    // from its process, does not.
    let environment = as_ada(
        port,
        key,
        &format!(
            "pid=$(systemctl --user show -P MainPID '{unit}') && [ \"$pid\" -gt 0 ] && \
             systemctl --user show-environment | grep -c '^LD_PRELOAD=' && \
             {{ tr '\\0' '\\n' < /proc/$pid/environ | grep -c '^LD_PRELOAD=' || true; }}"
        ),
        "the app's environment",
    );
    assert_eq!(
        environment.lines().collect::<Vec<_>>(),
        ["1", "0"],
        "the manager's LD_PRELOAD reached the app"
    );
    told_by_its_unit(port, key, name, unit);
}

/// The app's process is the app `name` where a service tells an app by
/// its unit -- the portal, through `atomos-peer` (decision 0227): the
/// image's unit `unit`, read from the process's control group, has the
/// form `atomos_peer::unit` reads as that app's own (decision 0239).
fn told_by_its_unit(port: u16, key: &Path, name: &str, unit: &str) {
    let group = as_ada(
        port,
        key,
        &format!("id -u && cat /proc/$(systemctl --user show -P MainPID '{unit}')/cgroup"),
        "the app's control group",
    );
    let (uid, text) = group
        .split_once('\n')
        .unwrap_or_else(|| panic!("no control group:\n{group}"));
    let uid: u32 = uid
        .trim()
        .parse()
        .unwrap_or_else(|error| panic!("{uid}: {}", atomos_error::said(&error)));
    let placement = atomos_peer::unit::read(text, uid);
    assert!(
        matches!(&placement, Ok(Some(placed)) if placed.app() == name.parse().map(Some)),
        "{placement:?} of {text}"
    );
}

/// The app ID Chromium names the scope it moves itself into by
/// (`app-org.chromium.Chromium-<pid>.scope`, Chromium's
/// `components/dbus/xdg/systemd.cc`).
const CHROMIUM_APP: &str = "org.chromium.Chromium";

/// Every process of Chromium's where it runs, as `ada`'s manager places
/// them: a line per process -- the unit, the process and its group file's
/// unified line -- of Chromium's unit and of every scope of Chromium's own,
/// the groups a delegated scope makes below it included.
const CHROMIUM_PLACES: &str = "for name in $(systemctl --user list-units --all --plain \
     --no-legend 'app-org.chromium.Chromium*' | cut -d' ' -f1); do \
     group=$(systemctl --user show -P ControlGroup \"$name\"); \
     for pid in $(cat \"/sys/fs/cgroup$group/cgroup.procs\" \"/sys/fs/cgroup$group\"/*/cgroup.procs \
     2>/dev/null); do \
     printf '%s %s %s\\n' \"$name\" \"$pid\" \"$(grep '^0::' /proc/$pid/cgroup)\"; \
     done; done";

/// The lines of [`CHROMIUM_PLACES`]'s readout that name a process and its
/// group: a process that ended between the two reads names none.
fn chromium_s_processes(readout: &str) -> Vec<(&str, &str)> {
    readout
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, ' ');
            let unit = parts.next()?;
            let group = parts.nth(1).filter(|group| group.starts_with("0::/"))?;
            Some((unit, group))
        })
        .collect()
}

/// Verifies: R22.35. Technique: scenario. Oracle: observation -- the
/// kernel's `/proc/<pid>/cgroup` of each of Chromium's processes, read
/// back through `atomos_peer::unit`.
///
/// Chromium started as an app in the apps' slice, by the unit the one
/// writer names for its app ID, keeps that app's identity where it moves
/// itself: where a person's manager answers on the bus, Chromium asks it
/// for a scope of its own and moves its browser process there (the
/// initstudy's finding, read in Chromium's `components/dbus/xdg/systemd.cc`),
/// which the step waits for; and every process of it, read from the
/// kernel's group file, is the app `org.chromium.Chromium` to the reader
/// every service tells an app by (decision 0227 amended 2026-12-23). What
/// it found is printed: each unit, process and group.
pub(crate) fn chromium_keeps_its_app_identity(port: u16, key: &Path) {
    let unit = atomos_peer::unit::app_unit(CHROMIUM_APP);
    as_ada(
        port,
        key,
        &format!(
            "rm -rf /tmp/chromium-identity && systemd-run --user --quiet --unit='{unit}' \
             --slice=app.slice /usr/lib/chromium/chromium --headless=new --no-first-run \
             --user-data-dir=/tmp/chromium-identity about:blank"
        ),
        "Chromium could not be started",
    );
    // Moved into its scope, its zygote and a renderer beside it: settled.
    let placed = as_ada_until(
        port,
        key,
        &format!("id -u && {CHROMIUM_PLACES}"),
        "Chromium in a scope of its own, with its zygote and a renderer",
        |said| {
            let processes = chromium_s_processes(said);
            processes.len() >= 3
                && processes.iter().any(|(unit, _)| {
                    unit.rsplit_once('.')
                        .is_some_and(|(_, kind)| kind == "scope")
                })
        },
    );
    println!("Chromium's processes, where they run:\n{placed}");
    let (uid, readout) = placed
        .split_once('\n')
        .unwrap_or_else(|| panic!("no processes:\n{placed}"));
    let uid: u32 = uid
        .trim()
        .parse()
        .unwrap_or_else(|error| panic!("{uid}: {}", atomos_error::said(&error)));
    let app: Result<Option<atomos_peer::unit::AppId>, _> = CHROMIUM_APP.parse().map(Some);
    for (unit, group) in chromium_s_processes(readout) {
        let placement = atomos_peer::unit::read(&format!("{group}\n"), uid);
        assert!(
            matches!(&placement, Ok(Some(placed)) if placed.app() == app),
            "{unit} {group}: {placement:?}"
        );
    }
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user stop '{unit}' 'app-org.chromium.Chromium-*.scope' && \
             rm -rf /tmp/chromium-identity"
        ),
        "Chromium could not be stopped",
    );
}
