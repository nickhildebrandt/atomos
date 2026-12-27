// SPDX-License-Identifier: Apache-2.0

//! A kiosk of one program in the atomos Desktop's compositor (M22.15; the
//! owner, 2026-12-22): the minimal image -- the compositor alone of the
//! desktop, the program and what both run on -- booted from its disk with a
//! screen, and asked as root over SSH what runs, and on the screen what it
//! shows. What the tests in `tests/qemu.rs` hold of it:
//!
//! - **it shows the program, full screen, alone**: the screen is the
//!   program's background from edge to edge; no shell's process runs; the
//!   compositor serves one socket, in the kiosk's runtime directory, and
//!   refuses a second client while the program is connected, so nothing
//!   else can put a window on the screen; the program runs in a unit of its
//!   own, never the compositor's child; and how long from the kernel's
//!   start, and from power-on, the program's first frame took, said;
//! - **no key leads out**: every chord that would switch the console, show
//!   another window, close the one shown, end the session or reboot the
//!   machine reaches the program and nothing else -- the console, the
//!   compositor and the program are the same ones afterwards;
//! - **the administrator's key is logind's to grant**: the chord the
//!   configuration names asks logind for the second console, which logind
//!   refuses until atomos's authority answers (decision 0293, roadmap
//!   M4.125), and the screen stays the program's, the same compositor and
//!   program in front;
//! - **a program killed comes back**: started again by its unit, the
//!   compositor itself untouched, and the journal names it -- the unit's
//!   restart, and the compositor's "left";
//! - **the screen blanks when it is told to, and wakes**: left alone for
//!   `blank_after`, the screen is dark; a key lights it again with the same
//!   program on it. Every check before it wakes the screen first.
//!
//! The program is `foot`, a terminal that speaks Wayland alone, told a
//! background colour no other part of the screen has, running a command
//! that prints nothing: what fills the screen is the program, and only it.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_qemu::machine::Display;
<<<<<<< 0f483eae02
use atomos_testkit::qemu::{Machine, Workspace, plain};
||||||| 9cf6fc58702b
use atomos_testkit::qemu::{Machine, Workspace, plain};
use atomos_testkit::timed::kernel_time;
=======
use atomos_testkit::qemu::{ClaimsTold, Machine, PoweredOn, Workspace, plain};
use atomos_testkit::timed::kernel_time;
>>>>>>> caa90019f4
use atomos_testkit::timeout::Timeout;

use super::booted::{every_claim_it_makes_about_itself, it_handed_over, reported_at, tail};
use super::building::{
    Starting, around, build_for_with_its_compositor, output, say_what_was_built,
};
use super::kept::{
    SSHD, SSHD_STARTED, said_again, said_on_the_console, times_said, with_ssh_forwarded,
};
use super::kiosk_world;
use super::login::logged_in_as;
use crate::common::fixtures::{ROOT_OVER_SSH, lobby_kiosk_reached_as_root};

/// The kiosk's unit: the compositor's, in the session.
const UNIT: &str = "atomos-kiosk.service";

/// The program's unit, beside it.
const PROGRAM_UNIT: &str = "atomos-kiosk-program.service";

/// How long the screen stays lit with nobody touching it, as the
/// configuration writes it and in seconds.
const BLANK_AFTER: (&str, u64) = ("1min", 60);

/// What the compositor says when a second client is refused.
const REFUSED: &str = "refused a second client of the kiosk";

/// What the compositor says when the program left.
const LEFT: &str = "the kiosk's program left";

/// The program's background, which nothing else on the screen is: a green
/// no theme uses.
pub(crate) const BACKGROUND: [u8; 3] = [0x00, 0x80, 0x40];

/// How far a channel may be from [`BACKGROUND`] and still be it: the
/// compositor's software renderer blends nothing here, but QEMU's screen
/// may round a channel.
const SLACK: u8 = 4;

/// The share of the screen the background is at least, the cursor's cell
/// and nothing else of the program's being another colour.
const FILLED: f64 = 0.99;

/// The administrator's chord, as the configuration writes it and as QEMU
/// presses it.
const ADMINISTRATOR_KEY: (&str, &[&str]) = ("Ctrl+Alt+F12", &["ctrl", "alt", "f12"]);

/// What the compositor says when logind refuses it the console the
/// administrator's chord asks for, before logind's answer
/// (`atomos_compositor::session`'s line of a switch not made).
const NO_SWITCH: &str = "no switch to virtual terminal 2: ";

/// What the compositor says as the kiosk's program connected to it.
pub(crate) const CONNECTED: &str = "the kiosk's program connected";

/// What the compositor says once the program showed its first frame: once
/// for each program that connected, to each compositor.
const FIRST_FRAME: &str = "the kiosk's program showed its first frame";

/// What the compositor says as it turns the screen off for want of input.
const SCREEN_OFF: &str = "the screen is off: ";

/// What the compositor says as it turns the screen on again.
const SCREEN_ON: &str = "the screen is on again: ";

/// The processes whose name is the first argument, one number a line: what
/// `pidof` says, from `/proc` alone, which every image has -- and, unlike
/// `pidof`, a success where there is none.
const PROCESSES_NAMED: &str = "named() { for process in /proc/[0-9]*; do \
                              [ \"$(cat \"$process/comm\" 2>/dev/null)\" = \"$1\" ] && \
                              echo \"${process#/proc/}\"; done; return 0; }";

/// The machine's file: the kiosk of one program on a graphical display, on
/// a US keyboard, with root reachable over SSH by a key its build makes
/// ([`ROOT_OVER_SSH`]).
fn configuration() -> String {
    let (key, _) = ADMINISTRATOR_KEY;
    let (blank, _) = BLANK_AFTER;
    let [red, green, blue] = BACKGROUND;
    format!(
        "description: A kiosk of one program\n\
         keyboard: us\n\
         locale: en_US.UTF-8\n\
         packages:\n  - foot\n  - fonts-dejavu-core\n\
         networks:\n  - network: office\n\
         users:\n  - name: kiosk\n    service: true\n\
         kiosk:\n  user: kiosk\n  command: [/usr/bin/foot, \
        '--override=colors.background={red:02x}{green:02x}{blue:02x}', --, /usr/bin/sleep, \
        infinity]\n  display: graphical\n  administrator_key: {key}\n  blank_after: {blank}\n\
         target: installation\n\
         sleep: allowed\n\
         {ROOT_OVER_SSH}"
    )
}

/// The kiosk booted and its claims told: the machine and its world, the
/// port its SSH is reached at, root's key, what it said up to its claims'
/// summary, and where its files are.
pub(crate) struct OneProgram {
    /// The machine, kept running while the value lives.
    pub(crate) machine: Machine,
    /// The world it goes out to, kept standing while the value lives.
    _world: Machine,
    /// The port its SSH is reached at.
    pub(crate) port: u16,
    /// root's key.
    pub(crate) root: PathBuf,
    /// What the machine said up to its claims' summary: the value is made
    /// once they are told, as one of them restarts the kiosk's session.
    told: ClaimsTold,
    /// Where its files are.
    pub(crate) at: PathBuf,
}

impl OneProgram {
    /// What `script` says, run by root; the test fails where it fails.
    pub(crate) fn as_root(&self, script: &str) -> String {
        let (ran, said) = logged_in_as("root", self.port, &self.root, script);
        assert!(ran, "root: {script}:\n{said}");
        said.trim().to_owned()
    }
}

/// The kiosk of one program, of the lobby example's project
/// ([`lobby_kiosk_reached_as_root`]), in a directory of `workspace` and its
/// world in another ([`kiosk_world`]): built with the compositor, its sizes
/// said, and started from its disk with a screen once its world stands --
/// its console watched from power-on, before anything else is asked of it, and the kiosk handed out once its
/// claims are told ([`PoweredOn::session`]).
pub(crate) fn a_kiosk_of_one_program(workspace: &Workspace) -> PoweredOn<OneProgram> {
    a_kiosk_of(workspace, &configuration())
}

/// The kiosk whose machine's file is `configuration`, of the lobby
/// example's project ([`lobby_kiosk_reached_as_root`]), in `workspace`, as
/// [`a_kiosk_of_one_program`] builds and starts it.
pub(crate) fn a_kiosk_of(workspace: &Workspace, configuration: &str) -> PoweredOn<OneProgram> {
    let (at, world_at) = (workspace.directory("kiosk"), workspace.directory("world"));
    let file = lobby_kiosk_reached_as_root(&at, configuration);
    let image = kiosk_world::built_beside_its_world(&world_at, || {
        build_for_with_its_compositor(
            &at,
            file.to_str().expect("a path that is text"),
            &kiosk_world::settings(),
        )
    });
    assert_eq!(&image[..2], b"MZ", "what came out is a PE image");
    say_what_was_built(&at);
    let disk = at.join("kiosk.qcow2");
    around(&disk, &image, &[], Starting::Built(&output(&at, "efi")));
    let world = kiosk_world::the_world_standing(&world_at, &file);
    let (machine, port) = with_ssh_forwarded(|intranet| {
        kiosk_world::the_kiosk_started((&at, &world_at), &disk, Display::Vga, intranet)
    });
    // Its power-on taken as the machine has started, as the desktop's is,
    // so that the two images' power-on times are measured alike.
    let root = at.join("keys/ssh-root");
    PoweredOn::new(machine, move |machine, told| OneProgram {
        machine,
        _world: world,
        port,
        root,
        told,
        at,
    })
}

/// That the kiosk sent on its intranet the test's own alone, root's SSH
/// ([`kiosk_world::sent_to_the_host_alone`]), whatever was asked of it
/// before.
pub(crate) fn it_sent_to_the_host_alone(kiosk: &OneProgram) {
    kiosk_world::sent_to_the_host_alone(
        &kiosk.at,
        kiosk_world::OfTheTest {
            served: &[],
            forwarded: &[SSHD],
        },
    );
}

/// Root logs in over SSH, asked once the machine said sshd is ready.
pub(crate) fn reachable(kiosk: &OneProgram) {
    said_on_the_console(&kiosk.machine, &[SSHD_STARTED], Timeout::Boot);
    let (root, said) = logged_in_as("root", kiosk.port, &kiosk.root, "true");
    assert!(
        root,
        "root could not log in: {said}\n{}",
        tail(&plain(&kiosk.machine.said()))
    );
}

/// Waits until the compositor says the program showed its first frame,
/// and answers when, by the kernel's clock as the console stamps the line,
/// and by the host's from power-on to the line's arrival -- asked first,
/// while the console is all that is watched.
<<<<<<< 0f483eae02
pub(crate) fn first_frame(kiosk: &OneProgram) -> (Duration, Duration) {
    let at = atomos_testkit::timed::reached(&kiosk.machine, FIRST_FRAME, Timeout::Boot)
        .unwrap_or_else(|unreached| {
            panic!(
                "the compositor never said the program showed a frame: {}",
                atomos_error::said(&*unreached)
            )
        });
    (at, kiosk.powered_on.elapsed())
||||||| 9cf6fc58702b
pub(crate) fn first_frame(kiosk: &OneProgram) -> (Duration, Duration) {
    let deadline = Instant::now() + Timeout::Boot.duration();
    loop {
        let said = plain(&kiosk.machine.said());
        if let Some(at) = said
            .lines()
            .find(|line| line.contains(FIRST_FRAME))
            .and_then(kernel_time)
        {
            return (at, kiosk.powered_on.elapsed());
        }
        assert!(
            Instant::now() < deadline,
            "the compositor never said the program showed a frame\n{}",
            tail(&said)
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the compositor's journal read every 250 ms for the program's first frame; the event it should wait on instead: the line, watched on the serial console as said_times waits"
        )]
        std::thread::sleep(Duration::from_millis(250));
    }
=======
pub(crate) fn first_frame(kiosk: &PoweredOn<OneProgram>) -> (Duration, Duration) {
    let deadline = Instant::now() + Timeout::Boot.duration();
    loop {
        let said = plain(&kiosk.watched().said());
        if let Some(at) = said
            .lines()
            .find(|line| line.contains(FIRST_FRAME))
            .and_then(kernel_time)
        {
            return (at, kiosk.powered_on().elapsed());
        }
        assert!(
            Instant::now() < deadline,
            "the compositor never said the program showed a frame\n{}",
            tail(&said)
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the compositor's journal read every 250 ms for the program's first frame; the event it should wait on instead: the line, watched on the serial console as said_times waits"
        )]
        std::thread::sleep(Duration::from_millis(250));
    }
>>>>>>> caa90019f4
}

/// Lights the screen, which may have blanked since the last key: Shift,
/// which the compositor swallows when it wakes the screen and the program
/// takes as nothing otherwise. Where the compositor said last that the
/// screen went off -- after it last said it on, and since the kiosk's unit
/// last started -- the compositor's word that the key woke it is waited
/// for; a lit screen says nothing of a key. Answers when it was pressed.
fn woken(kiosk: &OneProgram) -> Instant {
    let said = plain(&kiosk.machine.said());
    let last = |line: &str| said.rfind(line);
    let dark = last(SCREEN_OFF) > last(SCREEN_ON).max(last(&format!("Started {UNIT}")));
    let lit = said.matches(SCREEN_ON).count();
    let pressed = Instant::now();
    kiosk
        .machine
        .press_together(&["shift"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    if dark {
        said_again(
            &kiosk.machine,
            SCREEN_ON,
            lit,
            Timeout::Answer,
            "a key on the dark screen",
        );
    }
    pressed
}

/// The screen is the program's from edge to edge, once it settled and woke:
/// its background at every corner but the top left, where its cursor is,
/// and over all of it but the cursor's cell.
pub(crate) fn the_program_fills_the_screen(kiosk: &OneProgram, what: &str) {
    let deadline = Instant::now() + Timeout::Boot.duration();
    let _ = woken(kiosk);
    loop {
        let picture = kiosk
            .machine
            .screen()
            .unwrap_or_else(|error| panic!("{what}: {}", atomos_error::said(&error)));
        let near = |pixel: [u8; 3]| {
            pixel
                .iter()
                .zip(BACKGROUND)
                .all(|(&have, want)| have.abs_diff(want) <= SLACK)
        };
        let (width, height) = (picture.width, picture.height);
        let corners = [
            picture.pixels[width - 1],
            picture.pixels[(height - 1) * width],
            picture.pixels[height * width - 1],
            picture.pixels[(height / 2) * width + width / 2],
        ];
        if corners.into_iter().all(near) && picture.share_of(BACKGROUND, SLACK) >= FILLED {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: the program does not fill the screen -- {width}x{height}, mostly {:?}, \
            corners {corners:?}\n{}",
            picture.commonest(),
            tail(&plain(&kiosk.machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the screen read every second until the program fills it; the event it should wait on instead: the compositor's line of the program's frame, watched on the serial console as Machine::until_said waits"
        )]
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// What runs as the kiosk: the virtual terminal in front, the compositor's
/// process and the program's.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Running {
    /// The console in front, `tty1`.
    pub(crate) console: String,
    /// The kiosk's unit's main process: the compositor.
    pub(crate) compositor: String,
    /// The program's unit's main process: the program.
    pub(crate) program: String,
}

/// What runs now: each unit's main process, the program's a `foot` --
/// read once, after the compositor said the program showed its first
/// frame ([`first_frame`], [`a_program_killed_comes_back`], [`both_anew`]).
pub(crate) fn running(kiosk: &OneProgram) -> Running {
    let said = kiosk.as_root(&format!(
        "program=$(systemctl show -p MainPID --value {PROGRAM_UNIT}); \
        [ \"$(cat /proc/$program/comm 2>/dev/null)\" = foot ] || program=none; \
        echo \"$(cat /sys/class/tty/tty0/active)\" \
        \"$(systemctl show -p MainPID --value {UNIT})\" \"$program\""
    ));
    let [console, compositor, program] = said.split_whitespace().collect::<Vec<_>>()[..] else {
        panic!("what runs, unread: {said}")
    };
    assert_ne!(
        program,
        "none",
        "the program is not running: {said}\n{}",
        tail(&plain(&kiosk.machine.said()))
    );
    Running {
        console: console.to_owned(),
        compositor: compositor.to_owned(),
        program: program.to_owned(),
    }
}

/// The kiosk is the compositor and the program alone: the compositor in
/// its kiosk profile with no program of its own, no process of
/// the shell's anywhere, one socket a client could connect to -- the
/// compositor's, in the kiosk's runtime directory -- on which a second
/// client is refused while the program is connected, and the program the
/// main process of its own unit, the service manager's child.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn nothing_but_the_program(kiosk: &OneProgram, now: &Running) {
    let words = kiosk.as_root(&format!("tr '\\0' ' ' < /proc/{}/cmdline", now.compositor));
    assert!(
        words.starts_with("/usr/lib/atomos/atomos-compositor ")
            && words.ends_with(" --kiosk")
            && !words.contains("foot"),
        "{words}"
    );
    // Told its runtime directory by systemd, the unit's own: of the
    // session's variables PAM set, none it could not reach is left.
    let told = kiosk.as_root(&format!(
        "tr '\\0' '\\n' < /proc/{}/environ | grep -E '^{}=' | sort",
        now.compositor,
        super::SESSION_VARIABLES
    ));
    println!("the kiosk's compositor's session variables:\n{told}");
    assert_eq!(told, "RUNTIME_DIRECTORY=/run/atomos-kiosk", "{told}");
    // Named by the kernel's 15 characters of a process's name.
    let shell = kiosk.as_root(&format!(
        "{PROCESSES_NAMED}; named atomos-shell; named atomos-notifica"
    ));
    assert_eq!(shell, "", "a process of the shell's runs");
    let sockets = kiosk
        .as_root("find /run/atomos-kiosk /run/user -type s 2>/dev/null | grep wayland || true");
    assert_eq!(
        sockets, "/run/atomos-kiosk/wayland-0",
        "the compositor's socket, and no other"
    );
    let said = kiosk.as_root(&format!(
        "echo \"$(awk '/^PPid:/ {{ print $2 }}' /proc/{0}/status)\" \"$(id -u kiosk)\" \
         \"$(cat /proc/{0}/cgroup)\"",
        now.program
    ));
    let [parent, uid, group] = said.splitn(3, ' ').collect::<Vec<_>>()[..] else {
        panic!("the program's parent, account and group: {said}");
    };
    assert_eq!(parent, "1", "the program is the service manager's child");
    // Its own unit, in its account's slice under the logins' (Q-229,
    // measurement 0193, D-20261223-0720-3): what the seat shows is held
    // with the logins.
    assert_eq!(
        group,
        format!("0::/user.slice/user-{uid}.slice/{PROGRAM_UNIT}"),
        "the program in its own unit, in its account's slice"
    );
    // A second client -- root's, which the socket's mode does not keep out
    // -- is refused while the program is connected, and the program is
    // still the one on the screen.
    let second = kiosk.as_root(
        "timeout 20 env XDG_RUNTIME_DIR=/run/atomos-kiosk WAYLAND_DISPLAY=wayland-0 \
        /usr/bin/foot -- /usr/bin/true >/dev/null 2>&1; echo $?",
    );
    assert_ne!(second, "0", "a second client was served");
    let said = kiosk.as_root(&format!(
        "journalctl -b -o cat --no-pager | grep -cF \"{REFUSED}\" || true"
    ));
    assert_ne!(
        said, "0",
        "the compositor said nothing of the second client"
    );
    assert_eq!(&running(kiosk), now, "the second client changed the kiosk");
    the_program_fills_the_screen(kiosk, "after a second client was refused");
}

/// The chords that would leave a desktop's session, each pressed: none
/// leads out of the kiosk.
pub(crate) const ESCAPES: &[&[&str]] = &[
    // Another console.
    &["ctrl", "alt", "f2"],
    &["ctrl", "alt", "f3"],
    // Another window, the overview, the window closed.
    &["alt", "tab"],
    &["alt", "esc"],
    &["meta_l"],
    &["alt", "f4"],
    // The session or the machine ended.
    &["ctrl", "alt", "backspace"],
    &["ctrl", "alt", "delete"],
];

/// Presses every chord of [`ESCAPES`]: the same console, compositor and
/// program afterwards, and the program still filling the screen.
pub(crate) fn no_key_leads_out(kiosk: &OneProgram, before: &Running) {
    for chord in ESCAPES {
        let _ = woken(kiosk);
        kiosk
            .machine
            .press_together(chord)
            .unwrap_or_else(|error| panic!("{chord:?}: {}", atomos_error::said(&error)));
        #[expect(
            clippy::disallowed_methods,
            reason = "the time a chord is given to lead somewhere: a step not taken says nothing, so its absence is read after a span"
        )]
        std::thread::sleep(Duration::from_secs(2));
        assert_eq!(&running(kiosk), before, "{chord:?} led somewhere");
    }
    the_program_fills_the_screen(kiosk, "after every chord that leads out of a desktop");
}

/// How many pictures of the screen are taken after the administrator's
/// chord: some seconds of them on a build VM, each wholly the program's.
const CHORD_PICTURES: usize = 60;

/// The administrator's chord asks logind for the second console (decision
/// 0293, rule 2: logind's `SwitchTo`, the one way of every profile), which
/// logind refuses on every image until atomos's authority answers its
/// question (roadmap M4.125; no owner of polkit's name on the bus): the
/// screen stays the program's in every picture taken after it -- never
/// dark, as it would be had the compositor let go of its picture before
/// logind said yes --, the first console stays in front with the same
/// compositor and program, and the compositor says the refusal in the
/// journal. That the chord reaches the administrator's console is
/// 07-authority's claim, once the authority answers.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn the_administrator_s_refused_key_leaves_the_screen_alone(
    kiosk: &OneProgram,
    before: &Running,
) {
    let (_, pressed) = ADMINISTRATOR_KEY;
    let _ = woken(kiosk);
    let refused_before = plain(&kiosk.machine.said()).matches(NO_SWITCH).count();
    kiosk
        .machine
        .press_together(pressed)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for taken in 0..CHORD_PICTURES {
        let picture = kiosk
            .machine
            .screen()
            .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
        assert!(
            picture.share_of(BACKGROUND, SLACK) >= FILLED,
            "picture {taken} after the refused chord is not the program's: mostly {:?}",
            picture.commonest()
        );
    }
    // The compositor's lines of the refusal said since the chord, watched
    // for on the console -- where the test image's journal is forwarded --
    // until there is one.
    let said = plain(&kiosk.machine.waiting_for(
        &format!("{NO_SWITCH:?} again"),
        Timeout::Answer,
        |said| plain(said).matches(NO_SWITCH).count() > refused_before,
    ));
    let refused = said
        .lines()
        .filter(|line| line.contains(NO_SWITCH))
        .skip(refused_before)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !refused.is_empty(),
        "the compositor said nothing of the chord:\n{}",
        tail(&said)
    );
    println!("the kiosk's answer to the administrator's chord:\n{refused}");
    assert!(
        refused.contains("org.freedesktop.DBus.Error.AccessDenied"),
        "{refused}"
    );
    let polkit = kiosk.as_root(
        "busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus \
        NameHasOwner s org.freedesktop.PolicyKit1",
    );
    assert_eq!(polkit, "b false", "polkit's name on the bus");
    assert_eq!(
        &running(kiosk),
        before,
        "the kiosk, after the refused chord"
    );
    the_program_fills_the_screen(kiosk, "after the refused administrator's chord");
}

/// The program killed is started again by its unit -- the same
/// compositor, a new program -- which systemd says in the journal, and the
/// compositor that the program left; and it fills the screen again.
pub(crate) fn a_program_killed_comes_back(kiosk: &OneProgram, before: &Running) {
    let frames = times_said(&kiosk.machine, FIRST_FRAME);
    kiosk.as_root(&format!("kill -KILL {}", before.program));
    // Back once the compositor says the new program showed its first frame.
    said_again(
        &kiosk.machine,
        FIRST_FRAME,
        frames,
        Timeout::Boot,
        "the program killed did not come back",
    );
    let again = running(kiosk);
    assert_ne!(again.program, before.program, "the program, a new one");
    assert_eq!(
        again.compositor, before.compositor,
        "the compositor, untouched"
    );
    assert_eq!(again.console, "tty1");
    let restarted = kiosk.as_root(&format!(
        "journalctl -b -o cat --no-pager -u {PROGRAM_UNIT} | grep -cF 'Scheduled restart job' \
        || true"
    ));
    assert_ne!(restarted, "0", "the unit said nothing of starting it again");
    let left = kiosk.as_root(&format!(
        "journalctl -b -o cat --no-pager | grep -cF \"{LEFT}\" || true"
    ));
    assert_ne!(
        left, "0",
        "the compositor said nothing of the program leaving"
    );
    the_program_fills_the_screen(kiosk, "the program started again");
}

/// The compositor's account, which the kiosk module makes.
const SCREEN_ACCOUNT: &str = "atomos-kiosk-screen";

/// The program's account, the block's.
const PROGRAM_ACCOUNT: &str = "kiosk";

/// The program cannot reach the compositor but by its socket (CONTRIBUTING
/// §12b; the coordinator's decision of 2026-12-22): each runs as an account
/// of its own, the program the first of a PID namespace of its own; with
/// the program's own credentials, a `kill -STOP` of the compositor is
/// refused -- from the program's namespaces, where the compositor has no
/// number, and from the machine's, where it is another account's -- and so
/// is logind's `TerminateSession` of the compositor's session, which is not
/// the program's. The kiosk is the same afterwards, still on the screen.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn the_program_cannot_reach_the_compositor(kiosk: &OneProgram, now: &Running) {
    let owners = kiosk.as_root(&format!(
        "stat -c %U /proc/{} /proc/{}",
        now.compositor, now.program
    ));
    assert_eq!(
        owners.split_whitespace().collect::<Vec<_>>(),
        [SCREEN_ACCOUNT, PROGRAM_ACCOUNT],
        "the compositor's account and the program's"
    );
    let numbered = kiosk.as_root(&format!(
        "awk '/^NSpid:/ {{ print $NF }}' /proc/{}/status",
        now.program
    ));
    assert_eq!(numbered, "1", "the program, the first of its own namespace");
    // The program's credentials: its account, its group, and the
    // compositor's group, which reaches the socket.
    let as_the_program = format!(
        "setpriv --reuid=$(id -u {PROGRAM_ACCOUNT}) --regid=$(id -g {PROGRAM_ACCOUNT}) \
        --groups=$(id -g {SCREEN_ACCOUNT})"
    );
    let refused = |what: &str, script: &str| {
        let said = kiosk.as_root(&format!("{script} 2>&1; echo \"exit $?\""));
        assert!(!said.ends_with("exit 0"), "{what} was not refused: {said}");
        println!("{what}, refused: {said}");
        said
    };
    let inside = refused(
        "kill -STOP of the compositor from the program's own namespaces",
        &format!(
            "nsenter --target {} --pid --mount -- {as_the_program} sh -c 'kill -STOP {}'",
            now.program, now.compositor
        ),
    );
    assert!(inside.contains("No such process"), "{inside}");
    let outside = refused(
        "kill -STOP of the compositor as the program's account",
        &format!("{as_the_program} sh -c 'kill -STOP {}'", now.compositor),
    );
    assert!(outside.contains("Operation not permitted"), "{outside}");
    // The session logind made for the compositor's account on the first
    // console, as logind says it.
    let session = kiosk.as_root(&format!(
        "for id in $(loginctl show-user {SCREEN_ACCOUNT} --property=Sessions --value); do \
        [ \"$(loginctl show-session \"$id\" --property=TTY --value)\" = tty1 ] && echo \"$id\"; \
        done; true"
    ));
    assert!(
        !session.is_empty() && session.bytes().all(|byte| byte.is_ascii_alphanumeric()),
        "the compositor's session: {session:?}; its control group: {}",
        kiosk.as_root(&format!("cat /proc/{}/cgroup", now.compositor))
    );
    let terminated = refused(
        "TerminateSession of the compositor's session as the program's account",
        &format!(
            "{as_the_program} busctl --system call org.freedesktop.login1 \
            /org/freedesktop/login1 org.freedesktop.login1.Manager TerminateSession s {session}"
        ),
    );
    // Refused by logind for whom it asked -- the session is not the
    // program's, and no polkit would grant it -- the session there.
    assert!(terminated.contains("Access denied"), "{terminated}");
    let state = kiosk.as_root(&format!(
        "awk '/^State:/ {{ print $2 }}' /proc/{}/status; loginctl show-session {session} \
        --property=State --value",
        now.compositor
    ));
    assert!(
        !state.starts_with('T') && !state.ends_with("closing"),
        "the compositor stopped or its session ends: {state}"
    );
    assert_eq!(&running(kiosk), now, "the kiosk, the same afterwards");
    the_program_fills_the_screen(kiosk, "after the program's attempts on the compositor");
}

/// The compositor killed is started again by its unit, and the program with
/// it -- a new compositor and a new program, filling the screen again --
/// within the backoff's longest wait, which systemd says in the journal.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn a_compositor_killed_comes_back(kiosk: &OneProgram, before: &Running) -> Running {
    let frames = times_said(&kiosk.machine, FIRST_FRAME);
    kiosk.as_root(&format!("kill -KILL {}", before.compositor));
    let killed = Instant::now();
<<<<<<< 0f483eae02
    let again = both_anew(kiosk, before, frames, "killed");
||||||| 9cf6fc58702b
    let again = both_anew(kiosk, before, "killed");
=======
    let again = both_anew(kiosk, before, "compositor killed", |now| {
        now.compositor != before.compositor && now.program != before.program
    });
>>>>>>> caa90019f4
    println!(
        "the compositor killed: a new compositor and program {:?} after",
        killed.elapsed()
    );
    let restarted = kiosk.as_root(&format!(
        "journalctl -b -o cat --no-pager -u {UNIT} | grep -cF 'Scheduled restart job' || true"
    ));
    assert_ne!(restarted, "0", "the unit said nothing of starting it again");
    the_program_fills_the_screen(kiosk, "the compositor started again");
    again
}

/// The compositor stopped -- a loop that stands still -- falls silent, and
/// systemd's watchdog kills it and starts it again, and the program with
/// it: a stalled compositor is not a frozen screen for good.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn a_stalled_compositor_comes_back(kiosk: &OneProgram, before: &Running) -> Running {
    let frames = times_said(&kiosk.machine, FIRST_FRAME);
    kiosk.as_root(&format!("kill -STOP {}", before.compositor));
    let stopped = Instant::now();
<<<<<<< 0f483eae02
    let again = both_anew(kiosk, before, frames, "stopped");
||||||| 9cf6fc58702b
    let again = both_anew(kiosk, before, "stopped");
=======
    let again = both_anew(kiosk, before, "compositor stopped", |now| {
        now.compositor != before.compositor && now.program != before.program
    });
>>>>>>> caa90019f4
    println!(
        "the compositor stopped: a new compositor and program {:?} after",
        stopped.elapsed()
    );
    let watched = kiosk.as_root(&format!(
        "journalctl -b -o cat --no-pager -u {UNIT} | grep -F 'Watchdog timeout' || true"
    ));
    assert!(!watched.is_empty(), "systemd said nothing of its watchdog");
    println!("{watched}");
    the_program_fills_the_screen(kiosk, "the stalled compositor started again");
    again
}

<<<<<<< 0f483eae02
/// Waits for a new compositor and a new program after the compositor was
/// `what`, the compositor having said `frames` first frames before: the
/// new compositor's word that the new program showed its first frame,
/// within a scenario's time -- the backoff's longest wait, ten seconds
/// (`RECOVERY.last` of the module), and a boot's time to start them; then
/// both read, new, on the first console.
fn both_anew(kiosk: &OneProgram, before: &Running, frames: usize, what: &str) -> Running {
    said_again(
        &kiosk.machine,
        FIRST_FRAME,
        frames,
        Timeout::Scenario,
        &format!("the compositor {what} did not come back with its program"),
    );
    let now = running(kiosk);
    assert!(
        now.compositor != before.compositor && now.program != before.program,
        "the compositor {what}: not both anew: {now:?} after {before:?}\n{}",
        kiosk.as_root(&format!(
            "journalctl -b -o cat --no-pager -u {UNIT} -u {PROGRAM_UNIT} | tail -n 40"
        ))
    );
    assert_eq!(now.console, "tty1", "{now:?}");
    now
||||||| 9cf6fc58702b
/// The longest the units wait before they start the compositor or its
/// program again: the backoff's last step, `RECOVERY.last` of the module.
const LONGEST_BACKOFF: Duration = Duration::from_secs(10);

/// Waits for a new compositor and a new program after the compositor was
/// `what`: within the backoff's longest wait and a boot's time to start
/// them, on the first console.
fn both_anew(kiosk: &OneProgram, before: &Running, what: &str) -> Running {
    let deadline = Instant::now() + LONGEST_BACKOFF + Timeout::Boot.duration();
    loop {
        let now = running(kiosk);
        if now.compositor != before.compositor && now.program != before.program {
            assert_eq!(now.console, "tty1", "{now:?}");
            return now;
        }
        assert!(
            Instant::now() < deadline,
            "the compositor {what} did not come back with its program: {now:?}\n{}",
            kiosk.as_root(&format!(
                "journalctl -b -o cat --no-pager -u {UNIT} -u {PROGRAM_UNIT} | tail -n 40"
            ))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the compositor and its program asked over ssh every 500 ms; the event it should wait on instead: the units' lines of their restart, watched on the serial console as said_times waits"
        )]
        std::thread::sleep(Duration::from_millis(500));
    }
=======
/// The unit that holds the kiosk's console (decision 0293 rule 2): the
/// session unit's name with `-console`.
const HOLDER_UNIT: &str = "atomos-kiosk-console.service";

/// The workload killed whole, as the layers' claim kills it
/// (`layers:lower_layers_serve`, decision 0152): the kiosk goes on as it
/// was, nothing of it the workload's processes -- the compositor runs in
/// its login session's scope (Q-154), the program in its seat account's
/// slice (`user-<uid>.slice`) -- the same compositor and program filling
/// the screen on the first console; and the console's holder, which stands
/// in the agent's layer, is the same run of its unit and the same process
/// before and after.
pub(crate) fn the_workload_killed_leaves_the_holder(
    kiosk: &OneProgram,
    before: &Running,
) -> Running {
    let holder = || {
        kiosk.as_root(&format!(
            "systemctl show --value -p InvocationID -p MainPID {HOLDER_UNIT}"
        ))
    };
    let held = holder();
    assert!(
        !held.split_whitespace().any(|value| value == "0"),
        "the holder does not run: {held}"
    );
    kiosk.as_root("systemctl kill --signal=SIGKILL workload.slice");
    the_program_fills_the_screen(kiosk, "the kiosk after the workload was killed");
    let after = running(kiosk);
    assert_eq!(
        &after, before,
        "the compositor or the program ended with the workload"
    );
    assert_eq!(
        holder(),
        held,
        "the console's holder, its run and its process, the same after the workload was killed"
    );
    after
}

/// The longest the units wait before they start the compositor or its
/// program again: the backoff's last step, `RECOVERY.last` of the module.
const LONGEST_BACKOFF: Duration = Duration::from_secs(10);

/// Waits for what runs to be `anew` -- a new compositor and a new program,
/// or a new program alone -- after `what`, the compositor or the workload
/// set upon: within the backoff's longest wait and a boot's time to start
/// them, on the first console.
fn both_anew(
    kiosk: &OneProgram,
    before: &Running,
    what: &str,
    anew: impl Fn(&Running) -> bool,
) -> Running {
    let deadline = Instant::now() + LONGEST_BACKOFF + Timeout::Boot.duration();
    loop {
        let now = running(kiosk);
        if anew(&now) {
            assert_eq!(now.console, "tty1", "{now:?}");
            return now;
        }
        assert!(
            Instant::now() < deadline,
            "the {what} did not come back: {before:?} before, {now:?} now\n{}",
            kiosk.as_root(&format!(
                "journalctl -b -o cat --no-pager -u {UNIT} -u {PROGRAM_UNIT} | tail -n 40"
            ))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the compositor and its program asked over ssh every 500 ms; the event it should wait on instead: the units' lines of their restart, watched on the serial console as said_times waits"
        )]
        std::thread::sleep(Duration::from_millis(500));
    }
>>>>>>> caa90019f4
}

/// Left alone for [`BLANK_AFTER`] after a key, the screen is dark, and not
/// sooner; a key lights it again, the same compositor and program on it.
/// The compositor's journal lines are its session's scope's, which it left
/// the unit's control group for (Q-154): read on the console, where the
/// whole journal is forwarded.
pub(crate) fn the_screen_blanks_and_wakes(kiosk: &OneProgram, before: &Running) {
    let (_, seconds) = BLANK_AFTER;
    let pressed = woken(kiosk);
    // The compositor's word that it turned the screen off, which it says
    // once its modeset with every head off has returned: the screen is dark
    // by then.
    let blanked = format!("{SCREEN_OFF}{seconds} s without input");
    let blanked_before = times_said(&kiosk.machine, &blanked);
    said_again(
        &kiosk.machine,
        &blanked,
        blanked_before,
        Timeout::Scenario,
        "the screen left alone",
    );
    assert!(
        pressed.elapsed() >= Duration::from_secs(seconds),
        "dark {:?} after the last key, before its {seconds} s",
        pressed.elapsed()
    );
    let picture = kiosk
        .machine
        .screen()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        picture.share_of([0, 0, 0], SLACK) >= FILLED,
        "the compositor said the screen is off, and it is not dark -- mostly {:?}\n{}",
        picture.commonest(),
        tail(&plain(&kiosk.machine.said()))
    );
    the_program_fills_the_screen(kiosk, "woken by a key");
    assert_eq!(&running(kiosk), before, "the kiosk, the same after waking");
}

/// The boot handed over, nothing failed to start, and every claim the
/// machine makes about itself held -- the kiosk's among them, what the
/// compositor is handed of its screen too.
pub(crate) fn it_came_up(kiosk: &OneProgram) {
<<<<<<< 0f483eae02
    let answered = reported_at(&kiosk.machine, 0, Timeout::Boot);
    let said = plain(&kiosk.machine.said());
||||||| 9cf6fc58702b
    let said = plain(
        &kiosk
            .machine
            .until(&["TESTD summary"], Timeout::Boot.duration()),
    );
=======
    let said = plain(kiosk.told.said());
>>>>>>> caa90019f4
    it_handed_over(&said);
    let failures: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("Failed to start") && !line.contains("atomos-testd"))
        .collect();
    assert!(
        failures.is_empty(),
        "something failed to start: {failures:?}"
    );
    every_claim_it_makes_about_itself(&answered, &[], 30);
    for claim in [
        "kiosk:display",
        "kiosk:apart",
        "kiosk:watched",
        "kiosk:administrator-key",
        "kiosk:blank-after",
        "kiosk:devices",
    ] {
        assert!(
            answered.contains(&format!("TESTD ok {claim} ")),
            "{claim} was not held:\n{}",
            tail(&answered)
        );
    }
}
