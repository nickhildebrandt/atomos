// SPDX-License-Identifier: Apache-2.0

//! The desktop on a panel wider than sRGB, its colours mapped onto the
//! panel's primaries by a pass of the composition (decision 0430,
//! REQ-DISPLAY-13), seen on a real driver: the machine's virtio GPU, whose
//! CRTC has no colour pipeline, so that the pass is the compositor's way
//! there as on amdgpu's display engines before DCN.
//!
//! **The panel.** QEMU makes every monitor's EDID sRGB's -- it declares
//! sRGB its default colour space -- and has no option for another's. The
//! kernel is told one instead, as a person tells it of a monitor whose
//! EDID is wrong: `drm.edid_firmware` names a file for the connector,
//! which every read of its EDID takes in place of the monitor's own. The
//! machine's kernel (Linux 7.3.10, `atomos-base-line`'s recipe) reads it
//! on the virtio GPU too: `virtio_gpu_cmd_get_edid_cb`
//! (`drivers/gpu/drm/virtio/virtgpu_vq.c`) reads the EDID by
//! `drm_edid_read_custom`, which takes the override before the device's
//! blocks (`drm_edid_override_get`, `drivers/gpu/drm/drm_edid.c`), the
//! firmware file of `drm.edid_firmware` among them
//! (`drm_edid_load_firmware`, `drm_edid_load.c`), loaded from
//! `firmware_class.path` (both parameters 0644, set by root as the machine
//! runs). The file, [`p3_edid`], is QEMU's EDID of [`DENSE`] with Display
//! P3's primaries in its ten-bit fields and the sRGB bit off, its checksum
//! made again: the same monitor, mode and size, its colours wider. A
//! monitor told the head again -- [`PLAIN`], which QEMU tells as a change
//! of its display -- has the kernel read the EDID again, the override's.
//!
//! **What is held.** The compositor's word for the head, with the
//! panel's primaries; the kernel's EDID, byte for byte the override's;
//! and the screen: every pixel of it, the bar's clock left out, the
//! pixel the screen showed before mapped from sRGB onto those primaries
//! within [`SLACK`] -- [`mapped`], this module's own arithmetic, the
//! oracle, its matrix [`ONTO_P3`] computed apart from atomos-colour. The
//! Calculator is open: its accent blue moves by 21 in red, where the
//! background's dark violet moves by one.
//!
//! **The breaker.** The screen before, held to itself as the mapped one is
//! to it: the check refuses it -- a screen shown as drawn on the wide
//! panel is not passed.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::fmt::Write as _;
use std::path::Path;

use atomos_testkit::qemu::{Machine, Said, plain};
use atomos_testkit::screen::{Picture, point};
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::desktop::{
    BAR_HEIGHT, PARKED, as_ada, every_app_stopped_below, her_settings_for_the_pictures,
};
use super::desktop_apps::{activations, the_session_started};
use super::pooled::as_root;
use super::scaled::{DENSE, DENSE_EDID, PLAIN, calculator, clock_left_out, drawn, scaled};
use super::transfer::monitor;

/// The screen, in the monitor's pixels.
const SCREEN: (u32, u32) = DENSE.pixels;

/// How far a channel of the screen mapped may lie from [`mapped`]'s: the
/// eight bits of the canvas and of the surface each round once.
const SLACK: u8 = 2;

/// Display P3's primaries and white in the EDID's ten-bit fields, in
/// 1024ths, rounded: red, green, blue and white, each x then y (SMPTE
/// EG 432-1's primaries, D65).
const P3_FIELDS: [u16; 8] = [696, 328, 271, 707, 154, 61, 320, 337];

/// The matrix of sRGB's linear RGB onto that of [`P3_FIELDS`]'s
/// primaries, the white adapted by Bradford: SMPTE RP 177's normalised
/// primary matrices and Lam's cone matrix, computed in numpy apart from
/// atomos-colour on 2026-12-28 (fix round 1 of the block's review).
const ONTO_P3: [[f64; 3]; 3] = [
    [0.823_988_728_922, 0.177_707_150_386, -0.001_695_879_308],
    [0.032_747_631_869, 0.965_935_249_539, 0.001_317_118_592],
    [0.017_106_330_770, 0.072_505_507_769, 0.910_388_161_461],
];

/// What the compositor says of the head on the override: mapped by the
/// pass, its CRTC having no colour pipeline, with the figures of
/// [`P3_FIELDS`] to four places.
const SAID: &str = "Virtual-1: sRGB is mapped onto the panel's primaries by a pass over each \
                    frame, its CRTC having no colour pipeline: red 0.6797 0.3203, green 0.2646 \
                    0.6904, blue 0.1504 0.0596, white 0.3125 0.3291";

/// What it says of the head on QEMU's own EDID.
const AS_DRAWN: &str =
    "Virtual-1: its colours are shown as drawn: it declares sRGB its default colour space";

/// Where the override is served from, below `/run`.
const FIRMWARE: &str = "/run/atomos-panel-colours";

/// The override's name below [`FIRMWARE`].
const FILE: &str = "edid/p3.bin";

/// QEMU's EDID of [`DENSE`] ([`DENSE_EDID`]) with [`P3_FIELDS`] in its
/// colour characteristics (E-EDID 1.4 section 3.7, bytes 25 to 34: the
/// low two bits of each field in bytes 25 and 26, the high eight in 27 to
/// 34), the sRGB bit of its feature support byte (24, bit 2) off, and its
/// base block's checksum (byte 127) made again.
fn p3_edid() -> Vec<u8> {
    let mut edid = DENSE_EDID.to_vec();
    let low = |field: u16| u8::try_from(field & 0b11).expect("two bits");
    let [rx, ry, gx, gy, bx, by, wx, wy] = P3_FIELDS;
    edid[25] = (low(rx) << 6) | (low(ry) << 4) | (low(gx) << 2) | low(gy);
    edid[26] = (low(bx) << 6) | (low(by) << 4) | (low(wx) << 2) | low(wy);
    for (at, field) in P3_FIELDS.iter().enumerate() {
        edid[27 + at] = u8::try_from(field >> 2).expect("eight bits");
    }
    edid[24] &= !0b100;
    let sum = edid[..127]
        .iter()
        .fold(0_u8, |sum, &byte| sum.wrapping_add(byte));
    edid[127] = 0_u8.wrapping_sub(sum);
    edid
}

/// sRGB's transfer taken off an eight-bit value (IEC 61966-2-1:1999).
fn decoded(value: u8) -> f64 {
    let encoded = f64::from(value) / 255.0;
    if encoded <= 0.040_45 {
        encoded / 12.92
    } else {
        ((encoded + 0.055) / 1.055).powf(2.4)
    }
}

/// sRGB's transfer put back on linear light, as an eight-bit value.
fn encoded(linear: f64) -> f64 {
    let linear = linear.clamp(0.0, 1.0);
    255.0
        * if linear <= 0.003_130_8 {
            linear * 12.92
        } else {
            1.055 * linear.powf(1.0 / 2.4) - 0.055
        }
}

/// `pixel`, sRGB, mapped onto [`ONTO_P3`]'s primaries: each channel's
/// value, unrounded.
fn mapped(pixel: [u8; 3]) -> [f64; 3] {
    let linear = pixel.map(decoded);
    ONTO_P3.map(|row| {
        encoded(
            row.iter()
                .zip(linear)
                .map(|(coefficient, channel)| coefficient * channel)
                .sum(),
        )
    })
}

/// The places of the pixels of `after` that lie further than [`SLACK`]
/// from `before`'s mapped: none where every one is within it.
fn unmapped(before: &Picture, after: &Picture) -> Vec<usize> {
    assert_eq!((before.width, before.height), (after.width, after.height));
    before
        .pixels
        .iter()
        .zip(&after.pixels)
        .enumerate()
        .filter(|(_, (was, is))| {
            is.iter()
                .zip(mapped(**was))
                .any(|(&channel, wanted)| (f64::from(channel) - wanted).abs() > f64::from(SLACK))
        })
        .map(|(at, _)| at)
        .collect()
}

/// The pixel at `at` of `before` and of `after`, said: its place across and
/// down, and both colours.
fn both_at(before: &Picture, after: &Picture, at: usize) -> String {
    format!(
        "({}, {}): {:?} before, {:?} after",
        at % before.width,
        at / before.width,
        before.pixels[at],
        after.pixels[at]
    )
}

/// The compositor's line holding `text`, the first said after the first
/// `since` lines of what the machine said, waited for.
fn the_compositor_said(machine: &Machine, since: usize, text: &str) -> String {
    let heard = |said: &Said| {
        plain(said)
            .lines()
            .skip(since)
            .any(|line| line.contains(text))
    };
    let said = machine.waiting_for(text, Timeout::Boot.duration(), heard);
    plain(&said)
        .lines()
        .skip(since)
        .find(|line| line.contains(text))
        .map_or_else(
            || panic!("never said: {text}\n{}", tail(&plain(&said))),
            str::to_owned,
        )
}

/// The EDID the kernel read of the head, from its connector in sysfs, as
/// hexadecimal digits.
fn the_kernel_s_edid(port: u16, key: &Path) -> String {
    let read = as_ada(
        port,
        key,
        "od -An -v -tx1 /sys/class/drm/card*-Virtual-1/edid",
        "no EDID of the monitor",
    );
    read.split_whitespace().collect()
}

/// On [`DENSE`], its EDID QEMU's, the compositor shows the colours as
/// drawn and says why; told the override of a Display P3 panel
/// ([`p3_edid`]) and the head plugged again, the kernel reads the
/// override, the compositor says the head is mapped by a pass with the
/// panel's figures, and every pixel of the screen, the clock left out, is
/// the one before mapped onto P3 ([`unmapped`]) -- the Calculator's accent
/// among them, which the mapping moves --; the screen before, held to
/// itself, is refused (the breaker).
pub(crate) fn a_wide_panel_s_colours_are_mapped_by_the_pass(
    machine: &mut Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    the_session_started(port, key);
    println!("{}", the_compositor_said(machine, 0, AS_DRAWN));
    her_settings_for_the_pictures(machine, port, key);
    let _empty = every_app_stopped_below(machine, port, key, scaled(BAR_HEIGHT));
    let parked = (
        u32::try_from(scaled(PARKED.0 as usize)).expect("a pixel"),
        u32::try_from(scaled(PARKED.1 as usize)).expect("a pixel"),
    );
    point(&mut monitor(machine), parked, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    as_ada(port, key, &activations(&[calculator()]), "no Calculator");
    let before = clock_left_out(&drawn(machine, "the Calculator, as drawn"));
    // The override, written and named by root: each byte an octal escape
    // of printf's, so that none is read as its format.
    let edid = p3_edid();
    let bytes = edid.iter().fold(String::new(), |mut escaped, byte| {
        let _written = write!(escaped, "\\{byte:03o}");
        escaped
    });
    let since = machine.said().lines().count();
    let set = as_root(
        port,
        root,
        &format!(
            "set -e; mkdir -p {FIRMWARE}/edid; printf '{bytes}' > {FIRMWARE}/{FILE}; \
             printf %s {FIRMWARE} > /sys/module/firmware_class/parameters/path; \
             printf %s Virtual-1:{FILE} > /sys/module/drm/parameters/edid_firmware; \
             cat /sys/module/drm/parameters/edid_firmware"
        ),
    );
    assert_eq!(
        set.trim(),
        format!("Virtual-1:{FILE}"),
        "the override named"
    );
    machine.plug(0, &PLAIN);
    println!("{}", the_compositor_said(machine, since, SAID));
    assert_eq!(
        the_kernel_s_edid(port, key),
        atomos_hexadecimal::encode(&edid),
        "the kernel's EDID is the override's"
    );
    let after = clock_left_out(&drawn(machine, "the Calculator, mapped onto P3"));
    let off = unmapped(&before, &after);
    assert!(
        off.is_empty(),
        "{} pixels of the screen are not the one before mapped onto P3, the first at {}\n{}",
        off.len(),
        both_at(&before, &after, off[0]),
        tail(&plain(&machine.said()))
    );
    // The breaker: the screen as drawn, held to itself, is refused.
    let off = unmapped(&before, &before);
    assert!(!off.is_empty(), "a screen shown as drawn passes the check");
    println!(
        "the screen as drawn, held to itself: {} pixels off, the first at {}",
        off.len(),
        both_at(&before, &before, off[0])
    );
}

#[cfg(test)]
mod tests {
    use super::{DENSE_EDID, mapped, p3_edid};

    /// Technique: partition. Oracle: specification.
    /// The override is QEMU's EDID but for its colours, its sRGB bit and its
    /// checksum, which holds; the mapping keeps black and white and moves the
    /// accent blue, numpy's figures.
    #[test]
    fn the_override_is_qemu_s_edid_with_p3_s_colours_and_its_checksum() {
        let edid = p3_edid();
        assert_eq!(edid.len(), DENSE_EDID.len());
        let changed: Vec<usize> = (0..edid.len())
            .filter(|&at| edid[at] != DENSE_EDID[at])
            .collect();
        assert!(
            changed
                .iter()
                .all(|at| (24..=34).contains(at) || *at == 127),
            "{changed:?}"
        );
        assert_eq!(edid[24] & 0b100, 0);
        let sum = edid[..128]
            .iter()
            .fold(0_u8, |sum, &byte| sum.wrapping_add(byte));
        assert_eq!(sum, 0);
        for (pixel, wanted) in [
            ([0, 0, 0], [0.0, 0.0, 0.0]),
            ([255, 255, 255], [255.0, 255.0, 255.0]),
            ([53, 132, 228], [74.0, 130.0, 221.0]),
        ] {
            for (channel, wanted) in mapped(pixel).iter().zip(wanted) {
                assert!((channel - wanted).abs() <= 0.5, "{pixel:?}: {channel}");
            }
        }
    }
}
