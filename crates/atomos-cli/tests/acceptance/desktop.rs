// SPDX-License-Identifier: Apache-2.0

//! A desktop machine as its person finds it (roadmap M12.1): started under
//! Secure Boot straight into the person's session, the compositor serving
//! on the machine's screen within a bound, and every app of the kit drawing
//! its window there -- each held, alone on the screen, to a reference
//! picture of the screen. And the compositor's privileged interfaces on the
//! person's bus (decision 0219): a picture taken, and flashed on the
//! screen, for the portal's installed unit alone.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, asked, booted_from, card, described, plain};
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::building::{built_with_its_desktop, enrolled_firmware, signing_keys, started_from};
use super::kept::with_ssh_forwarded;
use super::login::{BOUNDED_CONFIGURATION, EXAMPLE_KEY, logged_in, logged_in_as};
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
const SLACK: u8 = 8;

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
/// for the compositor to serve on, and the card in the slot the bounded
/// fixture binds its `lan` to (`pci-0000:00:10.0`) -- the same for every
/// boot of it, the one broken again too, so that what it claims of its
/// screen and its network is there.
pub(crate) fn its_hardware(at: &Path, network: machine::Network) -> machine::Machine {
    machine::Machine {
        memory: machine::mebibytes(3072),
        processors: std::num::NonZeroU32::new(2).expect("two"),
        cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
        display: machine::Display::Vga,
        ..described(at)
    }
}

/// How many pictures a second apart are the same once the screen is still:
/// four, three seconds, so that a text cursor still blinking -- GTK blinks
/// it every 1.2 seconds for the first ten after a window has the focus --
/// is not taken for a still screen.
const STILL: usize = 4;

/// The screen once it is still: [`STILL`] pictures a second apart the same.
fn settled(machine: &Machine, what: &str) -> Picture {
    let deadline = Instant::now() + Timeout::Boot.duration();
    let mut same = 0;
    let mut before: Option<Picture> = None;
    loop {
        let now = machine
            .screen()
            .unwrap_or_else(|error| panic!("{what}: {}", atomos_journal::said(&error)));
        if before
            .as_ref()
            .is_some_and(|before| before.differing(&now, 0) == Some(0))
        {
            same += 1;
            if same + 1 >= STILL {
                return now;
            }
        } else {
            same = 0;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: the screen did not settle\n{}",
            tail(&plain(&machine.said()))
        );
        before = Some(now);
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Keys pressed in an app's window before its picture is taken: the Clocks
/// open on the World page, which shows the time of day with no world clock,
/// and a picture of the time is a picture of the moment it was taken; so
/// the Alarms page, `Alt+2`, whose empty state is the same at any hour.
const BEFORE_THE_PICTURE: &[(&str, &[&str])] = &[("atomos-clocks", &["alt", "2"])];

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
fn as_ada(port: u16, key: &Path, script: &str, what: &str) -> String {
    let (ran, said) = logged_in(port, key, script);
    assert!(ran, "{what}: {said}");
    said
}

/// Every app of the kit, started alone in the session by `ada`'s service
/// manager, draws its window: the screen, once still, is held to the app's
/// reference picture. The apps the session started are stopped first, so
/// that each is alone on the screen.
pub(crate) fn every_app_draws(machine: &Machine, port: u16, key: &Path) {
    let until = Instant::now() + Timeout::Boot.duration();
    while !logged_in(port, key, "true").0 {
        assert!(
            Instant::now() < until,
            "ada could not log in:\n{}",
            tail(&plain(&machine.said()))
        );
        std::thread::sleep(Duration::from_secs(3));
    }
    let units: Vec<String> = atomos_config::schema::desktop::APPS
        .iter()
        .map(|app| format!("app-{}.service", app.identifier))
        .collect();
    // The session started every one: each is running.
    let running = as_ada(
        port,
        key,
        &format!("systemctl --user is-active {}", units.join(" ")),
        "the session's apps are not all running",
    );
    assert_eq!(
        running.lines().filter(|line| *line == "active").count(),
        units.len(),
        "{running}"
    );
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
        let drawn = match BEFORE_THE_PICTURE
            .iter()
            .find(|(program, _)| *program == app.program)
        {
            Some((_, keys)) => {
                machine
                    .press_together(keys)
                    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
                settled(machine, app.program)
            }
            None => drawn,
        };
        let reference = references.join(format!("{}.ppm.gz", app.program));
        let differing = atomos_testkit::screen::held_to(&drawn, &reference, SLACK)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        println!(
            "{}: {differing:?} pixel(s) differ from its reference",
            app.program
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

/// The portal's unit, as the image will have it from atomos's portal (roadmap
/// M22.42) and the test lays it as root, in the running system's layer in
/// memory: a unit of the person's manager, in the session's slice, its file
/// under `/usr` -- here a stand-in that asks the compositor for a picture of
/// the screen's top left quarter once, and writes what it was answered to
/// the person's runtime directory, a refusal (busctl's 1) as well as a
/// picture, so that neither is a unit failed. Not by the configuration's `files`,
/// which copies nothing where systemd reads units from (§12).
const PORTAL: &str = "[Unit]\n\
     Description=A stand-in for the atomos portal: one picture of the top left quarter\n\
     \n\
     [Service]\n\
     Type=oneshot\n\
     Slice=session.slice\n\
     ExecStart=/usr/bin/busctl --user call de.ts13.atomos.Compositor /de/ts13/atomos/Compositor \
     de.ts13.atomos.Compositor.Screenshot Area iiuub 0 0 640 400 false\n\
     SuccessExitStatus=1\n\
     StandardOutput=truncate:%t/atomos-portal.said\n\
     StandardError=inherit\n";

/// Where the portal's unit is.
const PORTAL_UNIT: &str = "/usr/lib/systemd/user/atomos-portal.service";

/// What the compositor says once its privileged interfaces are served.
const INTERFACES_SERVED: &str =
    "the privileged interfaces are served as de.ts13.atomos.Compositor on the session's bus";

/// The portal's call, as `ada` makes it from a login of hers: in no unit.
const ASKED: &str = "busctl --user call de.ts13.atomos.Compositor /de/ts13/atomos/Compositor \
                     de.ts13.atomos.Compositor.Screenshot Area iiuub 0 0 640 400 false";

/// The area the portal asks for: the screen's top left quarter.
const AREA: (usize, usize, usize, usize) = (0, 0, 640, 400);

/// How much of `area` of `picture` -- its left, top, width and height --
/// holds pixels for which `holds` holds, from 0 to 1.
fn share_within(
    picture: &Picture,
    (left, top, width, height): (usize, usize, usize, usize),
    holds: impl Fn([u8; 3]) -> bool,
) -> f64 {
    let mut held = 0_u32;
    let mut all = 0_u32;
    for y in top..top + height {
        for x in left..left + width {
            all += 1;
            held += u32::from(holds(picture.pixels[y * picture.width + x]));
        }
    }
    f64::from(held) / f64::from(all.max(1))
}

/// Whether `pixel` is lighter than the background by more than the flash's
/// last sixth: white over it at an opacity past 0.07.
fn flashed(pixel: [u8; 3]) -> bool {
    pixel
        .iter()
        .zip(BACKGROUND)
        .all(|(&shown, under)| shown > under.saturating_add(16))
}

/// Whether `pixel` is the background's, give or take what the rasteriser
/// rounds.
fn background(pixel: [u8; 3]) -> bool {
    pixel
        .iter()
        .zip(BACKGROUND)
        .all(|(&shown, under)| shown.abs_diff(under) <= 2)
}

/// The console's line that says `what`, waited for within the boot's
/// bound.
fn console_line(machine: &Machine, what: &str) -> String {
    let deadline = Instant::now() + Timeout::Boot.duration();
    loop {
        let said = plain(&machine.said());
        if let Some(line) = said.lines().find(|line| line.contains(what)) {
            return line.to_owned();
        }
        assert!(
            Instant::now() < deadline,
            "the console never said {what:?}\n{}",
            tail(&said)
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// What the compositor said this boot, read from
/// the journal as root (`root` its key): every line of it, where the
/// console, under the load of a booting desktop, may carry fewer.
fn compositor_said(port: u16, root: &Path) -> String {
    let (read, said) = logged_in_as(
        "root",
        port,
        root,
        // By its program: its process leaves the unit for logind's scope of
        // the session, and its lines are the scope's.
        "journalctl -b -q --no-pager -o cat _EXE=/usr/lib/atomos/atomos-compositor",
    );
    assert!(read, "the session's journal could not be read: {said}");
    said
}

/// The compositor's line that says `what` ([`compositor_said`]), waited
/// for within the answer's bound.
fn compositor_line(port: u16, root: &Path, what: &str) -> String {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        let said = compositor_said(port, root);
        if let Some(line) = said.lines().find(|line| line.contains(what)) {
            return line.to_owned();
        }
        assert!(
            Instant::now() < deadline,
            "the compositor never said {what:?}:\n{said}"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The compositor's privileged interfaces on `ada`'s bus, as the portal
/// and everybody else finds them (decision 0219): served, said on the
/// console; a call of hers from a login refused, and of the portal's name
/// from a unit file in her home; and the portal's own unit, laid under
/// `/usr` by root (`root` its key), given its picture, which flashes on the
/// screen and is gone. The pictures of the screen before, during and after
/// the flash are written to `pictures`.
pub(crate) fn only_the_portal_takes_a_picture(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    pictures: &Path,
) {
    println!("{}", console_line(machine, INTERFACES_SERVED));
    let until = Instant::now() + Timeout::Boot.duration();
    while !logged_in(port, key, "true").0 {
        assert!(
            Instant::now() < until,
            "ada could not log in:\n{}",
            tail(&plain(&machine.said()))
        );
        std::thread::sleep(Duration::from_secs(3));
    }
    let (laid, said) = logged_in_as(
        "root",
        port,
        root,
        &format!("printf '%s' '{PORTAL}' > {PORTAL_UNIT}"),
    );
    assert!(laid, "the portal's unit could not be laid: {said}");
    as_ada(
        port,
        key,
        "systemctl --user daemon-reload",
        "ada's manager could not read the portal's unit",
    );

    // From a login of hers: in no unit at all.
    let refused = as_ada(
        port,
        key,
        &format!("{ASKED} 2>&1; echo status=$?"),
        "ada's login could not call",
    );
    println!("a login's call: {refused}");
    // busctl says the error's kind; the compositor says why.
    assert!(
        refused.contains("Access denied") && refused.contains("status=1"),
        "{refused}"
    );
    println!(
        "{}",
        compositor_line(port, root, "is in none of the units that may ask")
    );
    // The portal's name, from a unit file of hers that shadows the image's.
    let shadowed = as_ada(
        port,
        key,
        "mkdir -p ~/.config/systemd/user && \
         cp /usr/lib/systemd/user/atomos-portal.service ~/.config/systemd/user/ && \
         systemctl --user daemon-reload && \
         { systemctl --user start atomos-portal.service; \
           cat \"$XDG_RUNTIME_DIR/atomos-portal.said\"; } ; \
         rm ~/.config/systemd/user/atomos-portal.service && systemctl --user daemon-reload",
        "the portal's unit could not be shadowed",
    );
    println!("a unit file in the home: {shadowed}");
    assert!(shadowed.contains("Access denied"), "{shadowed}");
    println!(
        "{}",
        compositor_line(
            port,
            root,
            "unit atomos-portal.service is read from \"/home/ada/.config/systemd/user/\
             atomos-portal.service\", not from under /usr"
        )
    );
    // Neither was given a picture: the compositor took none.
    assert!(
        !compositor_said(port, root).contains("took a picture"),
        "a refused call was given a picture"
    );

    // The apps out of the way, stopped once her manager's reloads are
    // done -- a run of this test found the screen changed across them --
    // so that the screen is the background alone, before the flash and
    // after it.
    let units: Vec<String> = atomos_config::schema::desktop::APPS
        .iter()
        .map(|app| format!("app-{}.service", app.identifier))
        .collect();
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {}", units.join(" ")),
        "the apps could not be stopped",
    );
    let before = settled(machine, "no app on the screen");
    assert!(
        before.share_of(BACKGROUND, 2) > 0.99,
        "the screen is not the compositor's background alone: mostly {:?}",
        before.commonest()
    );

    the_portal_s_picture_flashes(machine, port, (key, root), &before, pictures);
}

/// The portal's own unit asks for its picture, as `ada`, while pictures of
/// the screen are taken -- the screen `before` it -- and the area taken
/// flashes, and nothing else, and is gone; the pictures written to
/// `pictures`.
fn the_portal_s_picture_flashes(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    before: &Picture,
    pictures: &Path,
) {
    // The portal's own unit: its picture, and the flash, caught by pictures
    // of the screen taken while it asks and after.
    let asking = std::thread::spawn({
        let key = key.to_owned();
        move || {
            logged_in(
                port,
                &key,
                "systemctl --user start atomos-portal.service; \
                 cat \"$XDG_RUNTIME_DIR/atomos-portal.said\"",
            )
        }
    });
    let mut shown = Vec::new();
    let started = Instant::now();
    let mut after = 0;
    // Until it was answered, and then as many as a software rasteriser's
    // slow frames and the flash's half second take: about 7 ms each, as
    // measured.
    while after < 120 {
        if asking.is_finished() {
            after += 1;
        }
        let at = started.elapsed();
        shown.push((
            at,
            machine
                .screen()
                .unwrap_or_else(|error| panic!("the screen: {}", atomos_journal::said(&error))),
        ));
    }
    let (ran, answered) = asking.join().expect("the portal's login");
    println!("the portal's unit: {answered}");
    assert!(ran, "{answered}");
    assert!(answered.starts_with("uuh 640 400 "), "{answered}");
    let (at, flash) = shown
        .iter()
        .max_by(|(_, one), (_, two)| {
            share_within(one, AREA, flashed).total_cmp(&share_within(two, AREA, flashed))
        })
        .expect("pictures of the screen");
    let rest = (640, 0, flash.width - 640, flash.height);
    println!(
        "{} pictures of the screen: the brightest, at {at:?}, has {:.3} of the area flashed and \
         {:.3} of the rest the background",
        shown.len(),
        share_within(flash, AREA, flashed),
        share_within(flash, rest, background)
    );
    assert!(
        share_within(flash, AREA, flashed) > 0.99,
        "the area taken flashed"
    );
    assert!(
        share_within(flash, rest, background) > 0.99,
        "nothing but the area flashed"
    );
    let after = settled(machine, "the flash gone");
    assert_eq!(
        before.differing(&after, SLACK),
        Some(0),
        "the flash is gone, and the screen as it was"
    );
    std::fs::create_dir_all(pictures).expect("a directory for the pictures");
    for (name, picture) in [("before", before), ("flash", flash), ("after", &after)] {
        std::fs::write(pictures.join(format!("{name}.ppm")), picture.ppm())
            .expect("a picture written");
    }
    // The compositor said it, naming who asked.
    println!(
        "{}",
        compositor_line(port, root, "took a picture of 640x400 for :1.")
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
