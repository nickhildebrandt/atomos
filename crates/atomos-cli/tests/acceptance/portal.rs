// SPDX-License-Identifier: Apache-2.0

//! The compositor's privileged interfaces on a machine with a desktop session,
//! as the portal and everybody else finds them on the person's bus (decision
//! 0219): served and said; a call from a login refused, the portal's name
//! from a unit file in the home, and the portal's name of a transient unit
//! while a program of the person's holds systemd's name (attack-r19-1: the
//! compositor asks only the manager PID 1 names hers, and refuses with the
//! word `impostor`); and the portal's installed unit given its picture,
//! which flashes on the screen and is gone; and a screen cast: a node of
//! the person's own PipeWire, which ends as its caller leaves.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_journal::message::compositor::{
    CALLER, CAST_NODE, COMPOSITOR_CALL_REFUSED, COMPOSITOR_CAST_ENDED, COMPOSITOR_CAST_NOT_STARTED,
    COMPOSITOR_CAST_STARTED, COMPOSITOR_INTERFACES_SERVED, COMPOSITOR_SCREENSHOT_TAKEN,
    PICTURE_SIZE, REFUSAL,
};
use atomos_modules::systemd::person;
use atomos_palette::BACKGROUND;
use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::compositor::{self, CompositorEntry};
use super::desktop::{BAR_HEIGHT, SLACK, as_ada, every_app_stopped, settled, timeless};
use super::login::{logged_in, logged_in_as, written_as};
use super::pooled::a_crate_s_tests;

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

/// The name the compositor's privileged interfaces are served as, which its
/// entry of their being served names.
const INTERFACES_NAME: &str = "de.ts13.atomos.Compositor";
/// The portal's unit as it asks for a screen cast of the screen's top left
/// quarter ([`PORTAL`]'s stand-in): the node of its stream written to the
/// person's runtime directory. `busctl` leaves the bus once answered, and
/// the stream ends with it.
const PORTAL_CASTING: &str = "[Unit]\n\
     Description=A stand-in for the atomos portal: one screen cast of the top left quarter\n\
     \n\
     [Service]\n\
     Type=oneshot\n\
     Slice=session.slice\n\
     ExecStart=/usr/bin/busctl --user call de.ts13.atomos.Compositor /de/ts13/atomos/Compositor \
     de.ts13.atomos.Compositor.ScreenCast RecordArea iiuub 0 0 640 400 false\n\
     SuccessExitStatus=1\n\
     StandardOutput=truncate:%t/atomos-portal.said\n\
     StandardError=inherit\n";

/// The portal's call, as `ada` makes it from a login of hers: in no unit.
const ASKED: &str = "busctl --user call de.ts13.atomos.Compositor /de/ts13/atomos/Compositor \
                     de.ts13.atomos.Compositor.Screenshot Area iiuub 0 0 640 400 false";

/// The impostor's program: `atomos-systemd-client`'s test program of its
/// own (`tests/impostor.rs`), whose one test takes systemd's name on the
/// bus `ATOMOS_IMPOSTOR_BUS` names, says so, lets it go once the FIFO
/// `ATOMOS_IMPOSTOR_UNTIL` names is ended, says so, and says who holds it
/// next.
const IMPOSTOR_TEST: &str =
    "a_program_of_the_person_s_holds_systemd_s_name_until_told_and_lets_it_go";

/// The impostor's steps, as `ada`, every wait an event's -- a line of the
/// impostor's read from a FIFO, the transient unit's output read to its
/// end --, never a time's: the impostor takes systemd's name; a transient
/// unit of the portal's name, started through her manager's private
/// socket (no `--wait`, which would ask on the bus), asks for a picture,
/// and its answer is read -- within 120 s, should the unit never write
/// it; the FIFOs lie in her runtime directory, which her units see, unlike
/// her login's `/tmp` --; the impostor is told to let go, and once it
/// has, her manager is re-executed, which asks for its name again
/// (systemd's own way back to it: sd-bus asked for it unqueued); the
/// impostor says who holds it next, and ends. `{ASKED}` is the call.
fn impostor_s_steps() -> String {
    format!(
        r#"D=$(mktemp -d -p "$XDG_RUNTIME_DIR") && mkfifo "$D/until" "$D/out" "$D/said" && chmod 0700 ~/atomos-impostor || exit 1
ATOMOS_IMPOSTOR_BUS="unix:path=$XDG_RUNTIME_DIR/bus" ATOMOS_IMPOSTOR_UNTIL="$D/until"   ~/atomos-impostor --exact {IMPOSTOR_TEST} --nocapture > "$D/out" 2>&1 &
exec 4< "$D/out"
held=0
while IFS= read -r line <&4; do echo "$line"; case $line in "impostor: held by "*) held=1; break;; esac; done
if [ $held = 1 ]; then
  systemd-run --user --quiet --unit=atomos-portal.service --slice=session.slice     -p "StandardOutput=file:$D/said" -p StandardError=inherit     /bin/sh -c '{ASKED} 2>&1; echo transient-status=$?'
  started=$?; echo "transient-started=$started"
  [ $started = 0 ] && timeout 120 cat "$D/said"
  : > "$D/until"
  while IFS= read -r line <&4; do echo "$line"; case $line in "impostor: let go"*) break;; esac; done
  systemctl --user daemon-reexec; echo "reexecuted=$?"
fi
cat <&4
wait $!; echo "impostor-exited=$?"
rm -rf "$D" ~/atomos-impostor"#
    )
}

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

/// What the compositor said this boot of `message`, read from the journal
/// as root (`root` its key) by the message's identity
/// ([`compositor::read_by_root`]).
fn compositor_said(
    port: u16,
    root: &Path,
    message: &atomos_catalogue::Entry,
) -> Vec<CompositorEntry> {
    compositor::read_by_root(port, root, &[message])
        .unwrap_or_else(|| panic!("the session's journal could not be read"))
}

/// The compositor's entry of `message` that is `the_one` -- by its fields
/// --, waited for within the answer's bound as the console grows by the
/// compositor's lines ([`compositor::awaited`]), read as root (`root` its
/// key) through `port`.
#[track_caller]
fn compositor_entry(
    machine: &Machine,
    (port, root): (u16, &Path),
    message: &atomos_catalogue::Entry,
    the_one: impl Fn(&CompositorEntry) -> bool,
) -> CompositorEntry {
    compositor::awaited(
        machine,
        (port, root),
        &[message],
        Timeout::Answer.duration(),
        |entries| entries.iter().any(&the_one),
    )
    .into_iter()
    .find(|entry| the_one(entry))
    .unwrap_or_else(|| panic!("the compositor said no such entry of {}", message.id))
}

/// Whether the compositor's `entry` names the caller it is of, its field
/// [`CALLER`], by a unique bus name.
fn names_its_caller(entry: &CompositorEntry) -> bool {
    matches!(entry.field(&CALLER).as_slice(), [caller] if caller.starts_with(":1."))
}

/// Whether the compositor refused a call in `entry` for `why`, its field
/// [`REFUSAL`], naming its caller ([`names_its_caller`]).
fn refused_for(entry: &CompositorEntry, why: &str) -> bool {
    entry.field(&REFUSAL) == [why] && names_its_caller(entry)
}

/// The compositor's privileged interfaces on `ada`'s bus, as the portal
/// and everybody else finds them (decision 0219): served, said in the
/// journal; a call of hers from a login refused, and of the portal's name
/// from a unit file in her home; and the portal's own unit, laid under
/// `/usr` by root (`root` its key), given its picture, which flashes on the
/// screen and is gone. The pictures of the screen before, during and after
/// the flash are written to `pictures`.
pub(crate) fn only_the_portal_takes_a_picture(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    (at, pictures): (&Path, &Path),
) {
    let served = compositor::awaited(
        machine,
        (port, root),
        &[&COMPOSITOR_INTERFACES_SERVED],
        Timeout::Boot.duration(),
        |entries| !entries.is_empty(),
    );
    assert!(
        served
            .iter()
            .all(|entry| entry.text.contains(INTERFACES_NAME)),
        "{served:?}"
    );
    println!("{served:?}");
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
    // Before the portal's unit is laid, whose name a transient unit could
    // not take then.
    an_impostor_of_the_manager_is_refused(machine, port, (key, root), at);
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
        refused.contains("Access denied") && refused.contains("status=1"),
        "{refused}"
    );
    println!(
        "{:?}",
        compositor_entry(machine, (port, root), &COMPOSITOR_CALL_REFUSED, |entry| {
            refused_for(entry, "outside-the-units")
        })
    );
    // The portal's name, from a unit file of hers that shadows the image's.
    let shadowed = as_ada(
        port,
        key,
        &format!(
            "mkdir -p ~/.config/systemd/user && \
             cp {} ~/.config/systemd/user/ && \
             systemctl --user daemon-reload && \
             {{ systemctl --user start atomos-portal.service; \
               cat \"$XDG_RUNTIME_DIR/atomos-portal.said\"; }} ; \
             rm ~/.config/systemd/user/atomos-portal.service && systemctl --user daemon-reload",
            portal_unit()
        ),
        "the portal's unit could not be shadowed",
    );
    println!("a unit file in the home: {shadowed}");
    assert!(shadowed.contains("Access denied"), "{shadowed}");
    println!(
        "{:?}",
        compositor_entry(machine, (port, root), &COMPOSITOR_CALL_REFUSED, |entry| {
            refused_for(entry, "uninstalled")
        })
    );
    // Neither was given a picture: the compositor took none.
    let taken = compositor_said(port, root, &COMPOSITOR_SCREENSHOT_TAKEN);
    assert!(
        taken.is_empty(),
        "a refused call was given a picture\n{}",
        compositor::Listing(&taken)
    );

    // The apps out of the way, stopped once her manager's reloads are
    // done -- a run of this test found the screen changed across them --
    // so that the screen is the background alone, before the flash and
    // after it.
    let before = every_app_stopped(machine, port, key);

    the_portal_s_picture_flashes(machine, port, (key, root), &before, pictures);
    the_portal_s_cast_is_a_node_of_her_pipewire(machine, port, (key, root));
}

/// The portal's own unit asks for a screen cast (M22.81): answered with a
/// node of `ada`'s own PipeWire, whose socket the session's unit is given
/// beside the bus's -- the person's sound and video server took the
/// compositor's stream into its graph -- and the cast ends as the portal's
/// stand-in leaves the bus, each said by the compositor naming the caller.
fn the_portal_s_cast_is_a_node_of_her_pipewire(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let (laid, said) = logged_in_as(
        "root",
        port,
        root,
        &format!("printf '%s' '{PORTAL_CASTING}' > {}", portal_unit()),
    );
    assert!(laid, "the portal's casting unit could not be laid: {said}");
    let answered = as_ada(
        port,
        key,
        "systemctl --user daemon-reload && systemctl --user start atomos-portal.service; \
         cat \"$XDG_RUNTIME_DIR/atomos-portal.said\"",
        "the portal's unit could not ask for a cast",
    );
    println!("the portal's cast: {answered}");
    let node = answered
        .trim()
        .strip_prefix("u ")
        .and_then(|node| node.parse::<u32>().ok())
        .unwrap_or_else(|| {
            panic!(
                "the portal's unit was given no node: {answered}\nthe compositor said:\n{}",
                compositor::Listing(&compositor_said(port, root, &COMPOSITOR_CAST_NOT_STARTED))
            )
        });
    let node = node.to_string();
    let started = compositor_entry(machine, (port, root), &COMPOSITOR_CAST_STARTED, |entry| {
        entry.field(&CAST_NODE) == [node.as_str()] && names_its_caller(entry)
    });
    println!("{started:?}");
    let caller = started.field(&CALLER).concat();
    let ended = compositor_entry(machine, (port, root), &COMPOSITOR_CAST_ENDED, |entry| {
        entry.field(&CALLER) == [caller.as_str()] && entry.text.ends_with(" left the bus")
    });
    println!("{ended:?}");
}

/// attack-r19-1: a program of `ada`'s takes systemd's name on her bus --
/// `atomos-systemd-client`'s impostor, built beneath `at` -- and a
/// transient unit of the portal's name asks for a picture: the compositor
/// asks the holder nothing, as PID 1 runs another process as her manager,
/// and refuses with the word `impostor`, said in its entry; the impostor
/// lets go, her manager re-executed holds its name again, and the
/// impostor's one test passed. Escape: ESC-86.
pub(crate) fn an_impostor_of_the_manager_is_refused(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    at: &Path,
) {
    let impostor = a_crate_s_tests(at, "atomos-systemd-client", "impostor");
    written_as("ada", port, key, "atomos-impostor", &impostor);
    let said = as_ada(
        port,
        key,
        &impostor_s_steps(),
        "the impostor's steps could not be run",
    );
    println!("the impostor's steps: {said}");
    assert!(
        said.contains("impostor: held by ")
            && said.contains("transient-started=0")
            && said.contains("Access denied")
            && said.contains("transient-status=1"),
        "the transient unit was not refused while the impostor held systemd's name: {said}"
    );
    println!(
        "{:?}",
        compositor_entry(machine, (port, root), &COMPOSITOR_CALL_REFUSED, |entry| {
            refused_for(entry, "impostor")
        })
    );
    assert!(
        said.contains("impostor: let go")
            && said.contains("reexecuted=0")
            && said.contains("impostor: held next by :1.")
            && said.contains("test result: ok. 1 passed")
            && said.contains("impostor-exited=0"),
        "the impostor did not let go, or her manager did not take its name again: {said}"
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
        compositor::Listing(&compositor_said(port, root, &COMPOSITOR_CALL_REFUSED))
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
        "{:?}",
        compositor_entry(
            machine,
            (port, root),
            &COMPOSITOR_SCREENSHOT_TAKEN,
            |entry| entry.field(&PICTURE_SIZE) == ["640x400"] && names_its_caller(entry)
        )
    );
}
