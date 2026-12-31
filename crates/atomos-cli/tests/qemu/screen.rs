// SPDX-License-Identifier: Apache-2.0

//! A machine something shows on the screen of, tested by `atomos test` on a
//! machine with a screen (roadmap M0.190): the lobby's kiosk, as an
//! operator tests it, every claim about its screen held -- as the
//! acceptance tests start a kiosk, with a virtio GPU that draws in 3D.
//!
//! And the oracle every test of a screen reads by, proved on a machine:
//! QEMU's VNC server, read by the test kit's one connection a machine
//! (`atomos_testkit::rfb`), shows the frame the guest's framebuffer holds,
//! pixel for pixel, at the mode the machine's card is told and at another,
//! and the next frame's first update arrives within a liveness bound.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_qemu::machine::{Display, MODE};
use atomos_testkit::qemu::{self, Machine, Machines, workspace};
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;

use crate::acceptance;
use crate::acceptance::atomos_test::{
    atomos_test_told, held_when_first_told, image_at_most, prober,
};
use crate::acceptance::building::started_from;
use crate::acceptance::desktop::its_hardware;
use crate::acceptance::pooled::as_root;
use crate::acceptance::vm::changed_in_its_project;
use crate::common::fixtures::{KIOSK_CONFIGURATION, office_left_to_the_settings};

/// The claims of the kiosk that need a screen to hold: its compositor runs
/// on the machine's display, its browser shows the page there, and what it
/// asks of devices is refused there (docs/modules/kiosk.md), the cards
/// among them.
const ON_ITS_SCREEN: [&str; 5] = [
    "kiosk:running",
    "kiosk:shows",
    "kiosk:display",
    "kiosk:devices",
    "kiosk:cards",
];

#[test]
fn the_lobby_s_kiosk_tested_by_atomos_test_holds_every_claim_of_its_screen() {
    // Technique: an end-to-end example (roadmap M0.190). Oracle: the
    // kiosk's claims (docs/modules/kiosk.md), each of which holds on a
    // machine with a screen, which `atomos test` starts each of a project with
    // (manual/src/concepts/how-a-machine-is-tested.md).
    // The kiosk and the prober beside it.
    let _machines =
        qemu::declared(Machines::of(1, image_at_most(), Display::OF_A_MACHINE).and(prober()));
    let at = workspace();
    let project = at.join("lobby");
    let kiosk = changed_in_its_project(&project, KIOSK_CONFIGURATION, |text| {
        office_left_to_the_settings(&text)
    });
    let settings = project.join("kiosk01.settings.yaml");
    std::fs::write(
        &settings,
        "hostname: kiosk01\nnetworks:\n  - network: office\n    socket: 52:54:00:00:10:01\n    \
         tagged: false\n",
    )
    .expect("the settings");
    let settings = settings.to_str().expect("a path that is text");
    let (said, passed) = atomos_test_told(
        &kiosk,
        &at,
        &[
            "--settings",
            settings,
            "--leave-out",
            "breaking",
            "--leave-out",
            "disturbing",
        ],
        &[],
    );
    assert!(passed, "the lobby's test failed:\n{said}");
    for claim in ON_ITS_SCREEN {
        assert_eq!(
            held_when_first_told(&said, claim),
            1,
            "{claim} held, on its screen:\n{said}"
        );
    }
}

/// The pattern the guest writes into its framebuffer, of `phase`, at
/// `(x, y)`: red, green and blue that differ from one pixel to the next in
/// every row and column, and from one phase to the next, so that a pixel
/// read from anywhere else, or of the frame before, is seen.
fn patterned(phase: u32, x: u32, y: u32) -> [u8; 3] {
    let low = |value: u32| value.to_le_bytes()[0];
    [
        low(x
            .wrapping_mul(7)
            .wrapping_add(y.wrapping_mul(13))
            .wrapping_add(phase)),
        low(x ^ y),
        low(x
            .wrapping_add(y.wrapping_mul(3))
            .wrapping_add(phase.wrapping_mul(85))),
    ]
}

/// The whole frame of [`patterned`]'s `phase` at `width` by `height`.
fn pattern(phase: u32, (width, height): (u32, u32)) -> Picture {
    Picture {
        width: usize::try_from(width).expect("a width"),
        height: usize::try_from(height).expect("a height"),
        pixels: (0..height)
            .flat_map(|y| (0..width).map(move |x| patterned(phase, x, y)))
            .collect(),
    }
}

/// What root runs to write [`patterned`]'s phase, its one word, into the
/// guest's framebuffer: every console let go of it first -- the kernel's
/// framebuffer console unbound, so that no text nor cursor of its is drawn
/// over the pattern -- then each row of the framebuffer's size, as the
/// kernel says it, written as its pixels are laid out, blue, green, red and
/// a byte unused, and its stride's padding. The image's Perl, the one
/// interpreter on it.
const WRITE_PATTERN: &str = r#"for console in /sys/class/vtconsole/vtcon*; do \
    grep -q 'frame buffer' "$console/name" && echo 0 > "$console/bind"; done; \
    perl -e '
    use strict; use warnings;
    my $phase = shift;
    sub read_one { open(my $f, "<", $_[0]) or die "$_[0]: $!"; my $l = <$f>; chomp $l; $l }
    my ($w, $h) = split /,/, read_one("/sys/class/graphics/fb0/virtual_size");
    my $stride = read_one("/sys/class/graphics/fb0/stride");
    open(my $fb, "+<", "/dev/fb0") or die "/dev/fb0: $!";
    binmode $fb;
    for my $y (0 .. $h - 1) {
        my $row = "";
        for my $x (0 .. $w - 1) {
            my $r = ($x * 7 + $y * 13 + $phase) & 255;
            my $g = ($x ^ $y) & 255;
            my $b = ($x + $y * 3 + $phase * 85) & 255;
            $row .= pack("CCCC", $b, $g, $r, 0);
        }
        $row .= "\0" x ($stride - 4 * $w);
        print $fb $row or die "write: $!";
    }
    close $fb or die "close: $!";
    print "written ${w}x${h}, stride $stride
";
    ' "#;

/// The bounded fixture -- root reached over SSH by `root`'s key -- built in
/// `at` and started from its disk on the one card that draws in 3D, its
/// mode `mode`: the machine, its forwarded port.
fn a_machine_showing(at: &Path, mode: (u32, u32)) -> (Machine, u16) {
    let key = at.join("key");
    let keyed = atomos_testkit::run::command("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "screen@test", "-f"])
        .arg(&key)
        .status()
        .expect("ssh-keygen starts");
    assert!(keyed.success(), "ssh-keygen made the key");
    let public = std::fs::read_to_string(at.join("key.pub")).expect("its public half");
    let configuration = acceptance::vm::changed_in_its_project(
        at,
        acceptance::login::BOUNDED_CONFIGURATION,
        |fixture| {
            crate::common::fixtures::edited(&fixture, acceptance::login::EXAMPLE_KEY, public.trim())
        },
    );
    acceptance::building::signing_keys(&at.join("keys"));
    acceptance::building::built(at, &configuration.display().to_string(), true, None);
    acceptance::building::its_raw_disk(at);
    let (machine, port) = acceptance::kept::with_ssh_forwarded(|network| {
        Machine::start(
            &acceptance::building::enrolled_firmware(&at.join("keys"), at),
            at,
            &atomos_qemu::machine::Machine {
                disks: vec![atomos_testkit::qemu::booted_from(&started_from(at))],
                display: Display::OF_A_MACHINE,
                mode,
                ..its_hardware(at, network)
            },
        )
    });
    let _keys =
        acceptance::kept::host_keys_at(&machine, port, "ssh-ed25519", Timeout::Boot.duration());
    (machine, port)
}

/// The machine's screen, read over its VNC server, held to the pattern of
/// each phase the guest writes into its framebuffer at `mode`: the first
/// read back pixel for pixel -- what the framebuffer holds, at its size, in
/// the place and colour of each pixel -- and the next one's first update
/// arriving, the frame then the next pattern whole. Each is waited for a
/// [`Timeout::Answer`]: that an update comes is the claim, how soon is no
/// oracle in QEMU (QEMU's VNC server looks for changes as seldom as every
/// 3 s where its display was idle, QEMU 10.0 `ui/vnc.h`).
fn the_screen_is_the_guest_s_frame_pixel_for_pixel(mode: (u32, u32)) {
    // The bounded fixture on its screen, given what its hardware gives it.
    let _machines = qemu::declared(Machines::of(
        1,
        acceptance::desktop::MEMORY,
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let (machine, port) = a_machine_showing(&at, mode);
    let root = at.join("keys/ssh-root");
    for phase in [0_u32, 1] {
        let written = as_root(port, &root, &format!("{WRITE_PATTERN}{phase}"));
        println!("phase {phase}: {}", written.trim());
        let wanted = pattern(phase, mode);
        let patience = Timeout::Answer.duration();
        let shown = atomos_testkit::screen::first_that(&machine, patience, |shown| {
            *shown == wanted
        })
        .unwrap_or_else(|waited| {
            let now = machine
                .shown()
                .unwrap_or_else(|error| panic!("the screen: {}", atomos_error::said(&error)));
            panic!(
                "phase {phase} of the pattern at {mode:?} was not read back: {}; {:?} of the \
                 frame read differ, the frame kept at {}",
                atomos_error::said(&waited),
                now.differing(&wanted, 0),
                machine
                    .keep(&now, &format!("pattern-{phase}.ppm"))
                    .map_or_else(
                        |error| atomos_error::said(&error),
                        |kept| kept.display().to_string()
                    )
            )
        });
        assert_eq!(
            (shown.width, shown.height),
            (wanted.width, wanted.height),
            "the frame read is not the machine's mode"
        );
    }
}

/// Verifies: the screen's oracle at the mode every test reads it at.
/// Technique: a pattern written by the guest, read back. Oracle: the
/// pattern, pixel for pixel.
#[test]
fn the_screen_read_over_vnc_is_the_guest_s_framebuffer_at_the_mode_of_a_machine() {
    the_screen_is_the_guest_s_frame_pixel_for_pixel(MODE);
}

/// Verifies: the screen's oracle at another mode than [`MODE`], wider and
/// taller in a ratio of its own. Technique: a pattern written by the guest,
/// read back. Oracle: the pattern, pixel for pixel.
#[test]
fn the_screen_read_over_vnc_is_the_guest_s_framebuffer_at_1920_by_1080() {
    the_screen_is_the_guest_s_frame_pixel_for_pixel((1920, 1080));
}

/// Verifies: the pattern the guest writes is the one the host compares
/// with. Technique: examples. Oracle: the formula, by hand.
#[test]
fn the_pattern_differs_from_pixel_to_pixel_and_from_phase_to_phase() {
    assert_eq!(patterned(0, 0, 0), [0, 0, 0]);
    assert_eq!(patterned(0, 1, 0), [7, 1, 1]);
    assert_eq!(patterned(0, 0, 1), [13, 1, 3]);
    assert_eq!(patterned(1, 0, 0), [1, 0, 85]);
    assert_eq!(patterned(0, 40, 0), [24, 40, 40]);
    let first = pattern(0, (4, 2));
    assert_eq!((first.width, first.height, first.pixels.len()), (4, 2, 8));
    assert_eq!(first.pixels[5], patterned(0, 1, 1));
    assert_ne!(first, pattern(1, (4, 2)));
}
