// SPDX-License-Identifier: Apache-2.0

//! The compositor's privileged interfaces on a machine with a desktop session,
//! as the portal and everybody else finds them on the person's bus (decision
//! 0219): served and said; a call from a login refused, and the portal's name
//! from a transient unit, from a unit file in the home and from the image's
//! unit under a drop-in of the person's -- each judged by the one judgement of
//! a unit the image installed (`atomos_systemd_client::unit::Unit::installed`)
//! on the person's real service manager; and the portal's installed unit
//! given its picture, which flashes on the screen and is gone.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_modules::systemd::person;
use atomos_palette::BACKGROUND;
use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::desktop::{BAR_HEIGHT, SLACK, as_ada, every_app_stopped, settled, timeless};
use super::login::{logged_in, logged_in_as};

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

/// Where the portal's unit is: where the image lays every unit of a
/// person's manager ([`person::DIRECTORY`]), so that the compositor
/// accepting the stand-in is the compositor accepting a unit laid where
/// the image's own are -- the portal's once M22.107 lays it.
fn portal_unit() -> String {
    format!("{}/atomos-portal.service", person::DIRECTORY)
}

/// What the compositor says once its privileged interfaces are served.
const INTERFACES_SERVED: &str =
    "the privileged interfaces are served as de.ts13.atomos.Compositor on the session's bus";

/// The portal's call, as `ada` makes it from a login of hers: in no unit.
const ASKED: &str = "busctl --user call de.ts13.atomos.Compositor /de/ts13/atomos/Compositor \
                     de.ts13.atomos.Compositor.Screenshot Area iiuub 0 0 640 400 false";

/// The portal's call from a transient unit of the portal's own name in the
/// session's slice, as any process of `ada`'s may make one while the image's
/// unit is not loaded (`systemd-run --user`): its group the portal's, its
/// unit made at the call, and unloaded as it ends however it ends
/// (`--collect`), so that the image's unit laid after is the one loaded.
const MADE: &str = "systemd-run --user --quiet --collect --unit=atomos-portal.service \
                    --slice=session.slice --pipe --wait /usr/bin/busctl --user call \
                    de.ts13.atomos.Compositor /de/ts13/atomos/Compositor \
                    de.ts13.atomos.Compositor.Screenshot Area iiuub 0 0 640 400 false";

/// A drop-in of `ada`'s on the portal's unit, as the person's manager reads
/// it from her home: it could give the image's unit another `ExecStart=`.
const DROP_IN: &str = "/home/ada/.config/systemd/user/atomos-portal.service.d/50-hers.conf";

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
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): a line on the serial console, the console's log read again every half second; the event it should wait on instead: the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once"
        )]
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
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): a line of the compositor's in the journal, read again over ssh every half second; the event it should wait on instead: the line as journald writes it, followed by one `journalctl --follow` over a single ssh session whose output is read until the line"
        )]
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The compositor's privileged interfaces on `ada`'s bus, as the portal
/// and everybody else finds them (decision 0219): served, said on the
/// console; a call of hers from a login refused, and of the portal's name
/// from a transient unit of hers, from a unit file in her home and from the
/// image's unit under a drop-in of hers; and the portal's own unit, laid under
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
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): ada's first login over ssh after the boot, asked again every three seconds; the event it should wait on instead: systemd-user-sessions' start, which lifts /run/nologin for every user but root, on the serial console (the serial log's growth, told by inotify's IN_MODIFY on the file QEMU writes the console to, each growth read once), after which the login is asked once"
        )]
        std::thread::sleep(Duration::from_secs(3));
    }
    // The portal's name, from a unit of hers made at the call: before the
    // image's unit is laid, as systemd makes no transient unit of a name it
    // loaded a file of.
    let made = as_ada(
        port,
        key,
        &format!("{MADE} 2>&1; echo status=$?"),
        "a transient unit of the portal's name could not be made",
    );
    println!("a transient unit: {made}");
    assert!(
        made.contains("Access denied") && made.lines().any(|line| line == "status=1"),
        "{made}"
    );
    println!(
        "{}",
        compositor_line(
            port,
            root,
            "unit atomos-portal.service is transient: made at run time, not installed"
        )
    );
    let (laid, said) = logged_in_as(
        "root",
        port,
        root,
        &format!("printf '%s' '{PORTAL}' > {}", portal_unit()),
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
        refused.contains("Access denied") && refused.lines().any(|line| line == "status=1"),
        "{refused}"
    );
    println!(
        "{}",
        compositor_line(port, root, "is in none of the units that may ask")
    );
    the_portal_s_unit_is_refused_as_she_changed_it(port, key, root);
    // None was given a picture: the compositor took none.
    assert!(
        !compositor_said(port, root).contains("took a picture"),
        "a refused call was given a picture"
    );

    // The apps out of the way, stopped once her manager's reloads are
    // done -- a run of this test found the screen changed across them --
    // so that the screen is the background alone, before the flash and
    // after it.
    let before = every_app_stopped(machine, port, key);

    the_portal_s_picture_flashes(machine, port, (key, root), &before, pictures);
}

/// The portal's unit as `ada` changed it, each start of it refused by the
/// compositor and the reason in its journal (`root` its key): a unit file of
/// hers under the portal's name that shadows the image's, and the image's
/// own under a drop-in of hers -- each read by her real service manager,
/// which says where it read the unit from, and judged by the one judgement
/// of a unit the image installed. The image's unit is as it was after each.
fn the_portal_s_unit_is_refused_as_she_changed_it(port: u16, key: &Path, root: &Path) {
    // The portal's name, from a unit file of hers that shadows the image's.
    let shadowed = as_ada(
        port,
        key,
        &format!(
            "mkdir -p ~/.config/systemd/user && \
             cp {} ~/.config/systemd/user/ && \
             systemctl --user daemon-reload && \
             {{ rm -f \"$XDG_RUNTIME_DIR/atomos-portal.said\"; \
               systemctl --user start atomos-portal.service; \
               cat \"$XDG_RUNTIME_DIR/atomos-portal.said\"; }} ; \
             rm ~/.config/systemd/user/atomos-portal.service && systemctl --user daemon-reload",
            portal_unit()
        ),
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
    // The image's own unit, changed by a drop-in of hers.
    let changed = as_ada(
        port,
        key,
        &format!(
            "mkdir -p {directory} && printf '[Service]\\n' > {DROP_IN} && \
             systemctl --user daemon-reload && \
             {{ rm -f \"$XDG_RUNTIME_DIR/atomos-portal.said\"; \
               systemctl --user start atomos-portal.service; \
               cat \"$XDG_RUNTIME_DIR/atomos-portal.said\"; }} ; \
             rm -r {directory} && systemctl --user daemon-reload",
            directory = DROP_IN.trim_end_matches("/50-hers.conf"),
        ),
        "the portal's unit could not be changed by a drop-in",
    );
    println!("a drop-in in the home: {changed}");
    assert!(changed.contains("Access denied"), "{changed}");
    println!(
        "{}",
        compositor_line(
            port,
            root,
            &format!("unit atomos-portal.service is read from \"{DROP_IN}\", not from under /usr")
        )
    );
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
                .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error))),
        ));
    }
    let (ran, answered) = asking.join().expect("the portal's login");
    println!("the portal's unit: {answered}");
    // Refused, the compositor's journal says why: busctl says only the
    // error's kind.
    assert!(
        ran && answered.starts_with("uuh 640 400 "),
        "the portal's unit was given no picture: {answered}\nthe compositor said:\n{}",
        compositor_said(port, root)
    );
    let (at, flash) = shown
        .iter()
        .max_by(|(_, one), (_, two)| {
            share_within(one, AREA, flashed).total_cmp(&share_within(two, AREA, flashed))
        })
        .expect("pictures of the screen");
    // The rest of the screen below the top bar, whose clock and icons are
    // drawn on it as they are.
    let rest = (
        640,
        BAR_HEIGHT,
        flash.width - 640,
        flash.height - BAR_HEIGHT,
    );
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
        timeless(before).differing(&timeless(&after), SLACK),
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
