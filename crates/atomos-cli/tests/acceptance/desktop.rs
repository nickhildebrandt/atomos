// SPDX-License-Identifier: Apache-2.0

//! A desktop machine as its person finds it (roadmap M12.1): started under
//! Secure Boot straight into the person's session, the compositor serving
//! on the machine's screen within a bound, and every app of the kit drawing
//! its window there -- each held, alone on the screen, to a reference
//! picture of the screen.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, asked, booted_from, card, described, plain};
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;

use super::alarms::CALL;
use super::booted::tail;
use super::building::{built_with_its_desktop, enrolled_firmware, signing_keys, started_from};
use super::kept::with_ssh_forwarded;
use super::login::{BOUNDED_CONFIGURATION, EXAMPLE_KEY, logged_in};
use super::vm::{changed_in_its_project, looked_up_by_nobody};
use crate::common::fixtures::edited;

/// What the compositor shows where no window is: `#241f31`, the darkest
/// colour of GNOME's default background (`atomos_compositor::paint`).
pub(crate) const BACKGROUND: [u8; 3] = [0x24, 0x1f, 0x31];

/// The longest the compositor may take from the kernel's start to serving
/// on the machine's screen. Measured: 7.1 s on atomos-build5 (2026-12-21,
/// KVM, 2 processors and 3 GiB for the guest, Mesa's softpipe); the bound
/// is about four times that, for a build VM under the load of other
/// tests.
pub(crate) const SERVED_WITHIN: Duration = Duration::from_secs(30);

/// How far a channel of a pixel may be from the reference's and the pixel
/// still be the same: Mesa's software rasteriser rounds its antialiasing by
/// the processor's vector unit, which differs between the VMs the test runs
/// on; nothing a person sees differs by this much.
pub(crate) const SLACK: u8 = 8;

/// The machine: the bounded fixture -- `ada` a person with a key the test
/// makes, logged in to over SSH -- with a desktop session for her.
/// Answers the machine, booted, the port its SSH is forwarded to, and the
/// key.
pub(crate) fn a_desktop_machine(at: &Path) -> (Machine, u16, PathBuf) {
    let key = at.join("key");
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "desktop@test", "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen runs; the effect stage checks that it is installed");
    assert!(made.success(), "no key was made");
    let public = std::fs::read_to_string(at.join("key.pub")).expect("its public half");
    let configuration = changed_in_its_project(at, BOUNDED_CONFIGURATION, |fixture| {
        format!(
            "{}\ndesktop:\n  users: [ada]\n",
            edited(&fixture, EXAMPLE_KEY, public.trim())
        )
    });
    looked_up_by_nobody(at);
    signing_keys(&at.join("keys"));
    let disk = built_with_its_desktop(at, &configuration.display().to_string());
    let file = at.join("desktop.qcow2");
    std::fs::write(&file, &disk).expect("a writable disk file");
    let (machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            at,
            &machine::Machine {
                disks: vec![booted_from(&started_from(at))],
                ports: vec![asked(at)],
                ..its_hardware(at, network)
            },
        )
    });
    (machine, port, key)
}

/// The machine's hardware, with no disk yet, its one card plugged into
/// `network`: memory and processors for the software rasteriser, a screen
/// for the compositor to serve on, a sound card for the person's sound
/// server to find, and the card in the slot the bounded fixture binds its
/// `lan` to (`pci-0000:00:10.0`) -- the same for every boot of it, the one
/// broken again too, so that what it claims of its screen, its sound and
/// its network is there.
pub(crate) fn its_hardware(at: &Path, network: machine::Network) -> machine::Machine {
    machine::Machine {
        memory: machine::mebibytes(3072),
        processors: std::num::NonZeroU32::new(2).expect("two"),
        cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
        display: machine::Display::Vga,
        sound: machine::Sound::Hda,
        ..described(at)
    }
}

/// How long the screen stays the same once it is still: four seconds, past
/// the end of what an app animates as its window appears and past the focus
/// outline a key press makes GTK show, which it hides three seconds after
/// the last key (`gtk_window_set_focus_visible`; measured, the Clocks'
/// "Add Alarm..." outlined from 0.6 to 3.8 seconds after `Alt+2`).
const STILL_FOR: Duration = Duration::from_secs(4);

/// How often the screen is looked at while it settles, from the start of
/// one picture to the next's -- or as often as QEMU's `screendump` allows,
/// where one takes longer (60 ms idle): a state that lasts longer than that
/// is seen. A picture a second missed one: GTK's caret blinks with a period
/// of 1.2 seconds, and on a loaded machine a second's pause and a
/// `screendump` came to that period, so that four pictures in a row fell on
/// its hidden phase and the Calculator was held to its reference without
/// its caret (50 pixels, its 2 by 25; the Text Editor's 1 by 17). A picture
/// each 200 ms sees the caret's shorter phase, 0.4 seconds, twice.
const LOOKED_AT_EVERY: Duration = Duration::from_millis(200);

/// The screen once it is still: every picture taken for [`STILL_FOR`], one
/// each [`LOOKED_AT_EVERY`], the same.
pub(crate) fn settled(machine: &Machine, what: &str) -> Picture {
    let deadline = Instant::now() + Timeout::Boot.duration();
    let mut still: Option<(Picture, Instant)> = None;
    loop {
        let looked = Instant::now();
        let now = machine
            .screen()
            .unwrap_or_else(|error| panic!("{what}: {}", atomos_error::said(&error)));
        let taken = Instant::now();
        match &still {
            Some((before, since)) if before.differing(&now, 0) == Some(0) => {
                if taken.duration_since(*since) >= STILL_FOR {
                    return now;
                }
            }
            _ => still = Some((now, taken)),
        }
        assert!(
            taken < deadline,
            "{what}: the screen did not settle\n{}",
            tail(&plain(&machine.said()))
        );
        std::thread::sleep(LOOKED_AT_EVERY.saturating_sub(looked.elapsed()));
    }
}

/// What the compositor says once it serves, on the machine's screen.
const SERVING: &str = "serving wayland-1 on DISPLAY-1, 1280x800";

/// Waits until the compositor says it serves on the machine's screen, and
/// answers when it said so, by the kernel's clock: the time from the
/// kernel's start to the desktop's, as the journal stamps the line on the
/// console.
pub(crate) fn served(machine: &Machine) -> Duration {
    let deadline = Instant::now() + Timeout::Boot.duration();
    loop {
        let said = plain(&machine.said());
        if let Some(at) = said
            .lines()
            .find(|line| line.contains(SERVING))
            .and_then(kernel_time)
        {
            return at;
        }
        assert!(
            Instant::now() < deadline,
            "the compositor never said it serves on the screen\n{}",
            tail(&said)
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The kernel's time a console line is stamped with, `[    7.075637] ...`.
fn kernel_time(line: &str) -> Option<Duration> {
    let stamp = line.trim_start().strip_prefix('[')?.split_once(']')?.0;
    stamp
        .trim()
        .parse::<f64>()
        .ok()
        .map(Duration::from_secs_f64)
}

/// Runs `script` as `ada`, in a login of hers, and fails saying `what`
/// where it fails.
pub(crate) fn as_ada(port: u16, key: &Path, script: &str, what: &str) -> String {
    let (ran, said) = logged_in(port, key, script);
    assert!(ran, "{what}: {said}");
    said
}

/// A value of a person's setting, as dconf keeps it.
#[derive(Debug, Clone, Copy)]
enum Setting {
    /// A boolean, `b`.
    Boolean(bool),
    /// A string, `s` -- an enumeration's too, by its nick.
    String(&'static str),
}

impl Setting {
    /// The value as a `GVariant` variant: its own bytes -- a boolean's one,
    /// a string's with its closing zero -- a zero, and its type.
    fn variant(self) -> Vec<u8> {
        let mut bytes = match self {
            Self::Boolean(value) => vec![u8::from(value)],
            Self::String(value) => [value.as_bytes(), &[0]].concat(),
        };
        bytes.push(0);
        bytes.push(match self {
            Self::Boolean(_) => b'b',
            Self::String(_) => b's',
        });
        bytes
    }
}

/// `ada`'s settings every picture of the screen is taken with, each a key
/// by its dconf path and its value: what makes an app draw one picture, the
/// same at any moment, where it would draw another by a timer or by the
/// time of day.
const FOR_THE_PICTURES: [(&str, Setting); 2] = [
    // `org.gnome.desktop.interface`'s `cursor-blink`, off: GTK reads it
    // through GSettings, the schema being on the machine, and draws the
    // caret of a text it has the focus in shown, never hidden -- as every
    // reference has it. Blinking, it is hidden for 0.8 of each 1.2 seconds
    // until ten seconds after the focus (the Calculator's 50 pixels, the
    // Text Editor's 17). Decision 0225 decided the same of its key scenes
    // (M22.102): a blink is a frame nobody asked for.
    (
        "/org/gnome/desktop/interface/cursor-blink",
        Setting::Boolean(false),
    ),
    // The Clocks' page, `panel`, the Alarms page, which the Clocks open on:
    // its empty state is the same at any hour, where the World page shows
    // the time of day. Set, not chosen by a key (`Alt+2`): a key makes GTK
    // show the focus outline of the button the focus is on for about three
    // seconds (856 pixels about "Add Alarm..."), which a picture taken
    // after three still seconds held; set, the page is drawn as it opens.
    ("/de/ts13/atomos/Clocks/panel", Setting::String("alarm")),
];

/// Waits until `ada` can log in.
pub(crate) fn its_person_logged_in(machine: &Machine, port: u16, key: &Path) {
    let until = Instant::now() + Timeout::Boot.duration();
    while !logged_in(port, key, "true").0 {
        assert!(
            Instant::now() < until,
            "ada could not log in:\n{}",
            tail(&plain(&machine.said()))
        );
        std::thread::sleep(Duration::from_secs(3));
    }
}

/// Sets `ada`'s [`FOR_THE_PICTURES`]: her own settings, written as a
/// settings app writes them, through dconf's service on her bus, before any
/// app the test starts and any picture it takes. The apps the session
/// started at boot follow each change as GSettings tells them.
pub(crate) fn her_settings_for_the_pictures(port: u16, key: &Path) {
    for (setting, value) in FOR_THE_PICTURES {
        let change = changeset(setting, value);
        let bytes: Vec<String> = change.iter().map(u8::to_string).collect();
        let tag = as_ada(
            port,
            key,
            &format!(
                "busctl --user call ca.desrt.dconf /ca/desrt/dconf/Writer/user \
                 ca.desrt.dconf.Writer Change ay {} {}",
                change.len(),
                bytes.join(" ")
            ),
            &format!("ada's {setting} could not be set"),
        );
        // The writer answers the change's tag, a string, once it is written.
        assert!(
            tag.starts_with("s \""),
            "dconf's writer answered {setting}'s change other than with its tag: {tag}"
        );
    }
}

/// A change of one key, as dconf's writer takes it
/// (`ca.desrt.dconf.Writer.Change`, `dconf_changeset_serialise`): the
/// `GVariant` `a{smv}` holding `key` and `value`, in the serialisation's
/// normal form (GLib's "`GVariant` Serialisation"). The entry is the key
/// with its closing zero, padding to the variant's alignment of eight, the
/// maybe's one child -- the variant ([`Setting::variant`]) -- with the
/// maybe's closing zero, and the key's end as the entry's one framing
/// offset; the array is the entry and its end, its one framing offset. Each
/// offset is a byte, which holds for an array of up to 255 bytes.
fn changeset(key: &str, value: Setting) -> Vec<u8> {
    let mut entry = key.as_bytes().to_vec();
    entry.push(0);
    let key_end = entry.len();
    entry.resize(entry.len().next_multiple_of(8), 0);
    entry.extend_from_slice(&value.variant());
    entry.push(0);
    let entry_end = entry.len() + 1;
    let offsets = [key_end, entry_end].map(|offset| {
        u8::try_from(offset)
            .ok()
            .filter(|offset| *offset < u8::MAX)
            .unwrap_or_else(|| panic!("{key}'s change is too long for offsets of a byte"))
    });
    entry.extend_from_slice(&offsets);
    entry
}

/// Every app of the kit, started alone in the session by `ada`'s service
/// manager, draws its window: the screen, once still, is held to the app's
/// reference picture. The apps the session started are stopped first, so
/// that each is alone on the screen.
pub(crate) fn every_app_draws(machine: &Machine, port: u16, key: &Path) {
    let units: Vec<String> = atomos_config::schema::desktop::APPS
        .iter()
        .map(|app| format!("app-{}.service", app.identifier))
        .collect();
    // The session started every one: each is running, once it has come
    // up -- a unit still starting says `activating`, and six apps starting
    // beside the compositor on a busy machine take their time.
    let up_by = Instant::now() + Timeout::Start.duration();
    loop {
        let running = as_ada(
            port,
            key,
            &format!("systemctl --user is-active {}", units.join(" ")),
            "the session's apps are not all running",
        );
        if running.lines().filter(|line| *line == "active").count() == units.len() {
            break;
        }
        assert!(
            Instant::now() < up_by,
            "the session's apps did not all come up:\n{running}"
        );
        std::thread::sleep(Duration::from_secs(1));
    }
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {}", units.join(" ")),
        "the apps could not be stopped",
    );
    let empty = settled(machine, "no app on the screen");
    assert!(
        empty.share_of(BACKGROUND, 2) > 0.99,
        "the screen is not the compositor's background alone: mostly {:?}",
        empty.commonest()
    );
    let references = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/desktop");
    for (app, unit) in atomos_config::schema::desktop::APPS.iter().zip(&units) {
        let started = Instant::now();
        as_ada(
            port,
            key,
            &format!("systemctl --user start {unit}"),
            &format!("{} could not be started", app.program),
        );
        // Drawn: the screen is the background no more, and still.
        let deadline = Instant::now() + Timeout::Boot.duration();
        let drawn = loop {
            let shown = settled(machine, app.program);
            if shown.share_of(BACKGROUND, 2) < 0.95 {
                break shown;
            }
            assert!(
                Instant::now() < deadline,
                "{} drew no window\n{}",
                app.program,
                tail(&plain(&machine.said()))
            );
            std::thread::sleep(Duration::from_secs(1));
        };
        let reference = references.join(format!("{}.ppm.gz", app.program));
        let differing = atomos_testkit::screen::held_to(&drawn, &reference, SLACK)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // How long it took to be still, for the record: a caret blinking
        // keeps a window from being still until GTK ends its blink, ten
        // seconds after the focus.
        println!(
            "{}: {differing:?} pixel(s) differ from its reference, still {:?} after its start",
            app.program,
            started.elapsed()
        );
        assert_eq!(
            differing,
            Some(0),
            "{} drew other than {}: look at the screen with ATOMOS_BLESS=1, and keep it \
             where it is meant",
            app.program,
            reference.display()
        );
        as_ada(
            port,
            key,
            &format!("systemctl --user stop {unit}"),
            &format!("{} could not be stopped", app.program),
        );
        let _ = settled(machine, "the app gone");
    }
}

/// An alarm rung while the Clocks are closed opens them, where no
/// notification server runs to show its Stop and Snooze: the stand-in for
/// the notification daemon (M22.12). The alarm, set through the alarm
/// service's interface to ring two minutes on, rings; the bus starts the
/// Clocks for their name by their unit, and their window -- the ringing
/// page -- is on the screen; then the alarm is stopped and taken away.
pub(crate) fn an_alarm_opens_the_clocks(machine: &Machine, port: u16, key: &Path) {
    let clocks = format!("app-{}.service", atomos_config::schema::desktop::CLOCKS);
    let state = |what: &str| {
        as_ada(
            port,
            key,
            &format!("systemctl --user is-active {clocks} || true"),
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
        empty.share_of(BACKGROUND, 2) > 0.99,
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
            "{CALL} StopAlarm s {id} && {CALL} RemoveAlarm s {id} && systemctl --user stop {clocks}"
        ),
        "the alarm could not be stopped",
    );
}

/// The screen's size, as the compositor serves it ([`SERVING`]).
const SCREEN: (u32, u32) = (1280, 800);

/// An app as [`two_apps_arranged`] places it: started, then dragged by its
/// header bar from `from` to `to` on the screen.
struct Arranged {
    /// Its application identifier, the name of its unit.
    identifier: &'static str,
    /// Where its header bar is taken.
    from: (u32, u32),
    /// Where it is let go.
    to: (u32, u32),
}

/// Two apps as a person arranges them by their header bars, which the
/// website shows (roadmap M14.48): the Clocks on their Alarms page moved
/// left, the Calculator moved right and down over the Clocks' corner with
/// 6 x 7 worked out in it, the pointer let rest on the background. The
/// compositor moves a window by its header bar, stacks the one used last
/// above the other with its shadow, and draws both where they were left;
/// the screen is held to its reference picture -- the one picture of the
/// desktop the site shows, so that it is never other than what the machine
/// draws. Every app is stopped before, as [`every_app_draws`] leaves them.
pub(crate) fn two_apps_arranged(machine: &Machine, port: u16, key: &Path) {
    let mut before = settled(machine, "no app on the screen");
    // Each app started, drawn, then dragged by an empty part of its header
    // bar -- the Clocks' between its + button and its tabs, the
    // Calculator's between its back button and its mode -- by as much as
    // `to` is from `from`.
    let apps = [
        Arranged {
            identifier: "de.ts13.atomos.Clocks",
            from: (320, 78),
            to: (200, 78),
        },
        Arranged {
            identifier: "de.ts13.atomos.Calculator",
            from: (540, 236),
            to: (916, 276),
        },
    ];
    for Arranged {
        identifier,
        from,
        to,
    } in apps
    {
        as_ada(
            port,
            key,
            &format!("systemctl --user start app-{identifier}.service"),
            &format!("{identifier} could not be started"),
        );
        let deadline = Instant::now() + Timeout::Boot.duration();
        let drawn = loop {
            let shown = settled(machine, identifier);
            if shown != before {
                break shown;
            }
            assert!(
                Instant::now() < deadline,
                "{identifier} drew no window\n{}",
                tail(&plain(&machine.said()))
            );
            std::thread::sleep(Duration::from_secs(1));
        };
        // QMP takes one client at a time: asked anew for each, as each
        // picture of the screen is.
        atomos_testkit::screen::drag(&mut machine.monitor().expect("QMP"), from, to, SCREEN)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let moved = settled(machine, identifier);
        // Compared by count, so that a failure names no million pixels.
        assert_ne!(
            moved.differing(&drawn, 0),
            Some(0),
            "{identifier} did not move when dragged"
        );
        before = moved;
    }
    machine
        .press(&["6", "kp_multiply", "7", "kp_enter"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_testkit::screen::point(&mut machine.monitor().expect("QMP"), (1220, 760), SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let arranged = settled(machine, "the two apps");
    let reference = Path::new(env!("CARGO_MANIFEST_DIR")).join(ARRANGED);
    let differing = atomos_testkit::screen::held_to(&arranged, &reference, SLACK)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    println!("the two apps arranged: {differing:?} pixel(s) differ from the reference");
    assert_eq!(
        differing,
        Some(0),
        "the two apps arranged are drawn other than {}: look at the screen with \
         ATOMOS_BLESS=1, and keep it where it is meant",
        reference.display()
    );
}

/// The reference picture of [`two_apps_arranged`], from the crate: the
/// picture of the atomos Desktop the website shows (`site/site.yaml`).
const ARRANGED: &str = "tests/golden/desktop/arranged.ppm.gz";

#[test]
fn a_change_of_a_setting_is_serialised_as_glib_serialises_it() {
    // GLib 2.84's own bytes of each `a{smv}` (`g_variant_get_data`), the
    // independent oracle: `{'/org/gnome/desktop/interface/cursor-blink':
    // <false>}`, the same with `true`, whose one byte differs, and
    // `{'/de/ts13/atomos/Clocks/panel': <'alarm'>}`.
    let caret = "/org/gnome/desktop/interface/cursor-blink";
    let mut caret_off = caret.as_bytes().to_vec();
    caret_off.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 98, 0, 42, 53]);
    assert_eq!(changeset(caret, Setting::Boolean(false)), caret_off);
    let mut caret_on = caret_off.clone();
    caret_on[48] = 1;
    assert_eq!(changeset(caret, Setting::Boolean(true)), caret_on);
    let panel = "/de/ts13/atomos/Clocks/panel";
    let mut alarms = panel.as_bytes().to_vec();
    alarms.extend_from_slice(&[0, 0, 0, 0, 97, 108, 97, 114, 109, 0, 0, 115, 0, 29, 42]);
    assert_eq!(changeset(panel, Setting::String("alarm")), alarms);
    // What the test sends is those bytes: the caret off, the Alarms page.
    assert_eq!(
        FOR_THE_PICTURES.map(|(key, value)| changeset(key, value)),
        [caret_off, alarms]
    );
}

#[test]
fn a_console_line_s_stamp_is_the_kernel_s_time() {
    assert_eq!(
        kernel_time("[    7.075637] env[611]: serving wayland-1"),
        Some(Duration::from_secs_f64(7.075_637))
    );
    assert_eq!(kernel_time("env[611]: serving wayland-1"), None);
    assert_eq!(kernel_time("[ soon ] serving"), None);
}
