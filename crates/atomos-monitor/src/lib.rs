// SPDX-License-Identifier: GPL-3.0-or-later

//! The monitors of a machine as the compositor configures them, without a
//! device: who each is, which of its modes is shown, at which scale, which
//! monitor the desktop is shown on, and -- decision 0341 -- every set of
//! monitors remembered with its arrangement and the places of its windows,
//! so that a dock, a lid or a monitor waking restores everything. The
//! decisions of Mutter's `MetaMonitor`, `MetaMonitorConfigManager` and
//! `MetaMonitorConfigStore`, and of `KWin`'s `OutputConfigurationStore`,
//! that need no kernel, kept pure so that every one of them is tested here;
//! the compositor reads the device and applies what they answer, and the
//! Settings' Displays page asks the compositor for the same values.
//!
//! - [`edid`]: a monitor's EDID read.
//! - [`set`]: a set of monitors recognised by who they are, the connector
//!   only between monitors alike in every other word.
//! - [`arrangement`]: where the monitors stand beside one another, written
//!   without a scale, and laid out in logical pixels for a person's scales.
//! - [`layout`]: the machine's part of a set's configuration -- the monitors
//!   shown, their modes, rotations and arrangement -- remembered per set
//!   (decision 0294 point 5).
//! - [`preference`]: each person's part -- each monitor's scale, and each
//!   set's primary monitor.
//! - [`configuration`]: the two joined into what is shown, and a
//!   configuration asked for parted into them again.
//! - [`settling`]: arrivals and departures settled before anything moves.
//! - [`places`]: which window was on which monitor and workspace, kept per
//!   set and returned when the set returns.
//! - [`trial`]: a change made by hand, taken back unless it is confirmed.
//!
//! A scale is `atomos-display-scale`'s [`Scale`], the one type of it that
//! the compositor draws at and tells its clients; which scales a monitor
//! may have ([`offered_scales`]) and which it is given where no person set
//! one ([`choose_scale`]) are decided here.
//!
//! **The mode** is the monitor's preferred one, as the kernel marks it from
//! its EDID: a panel's native mode. Where the kernel marks none -- modes
//! of its own or of an EDID it was told to use -- the one of the EDID's
//! preferred timing, by its size and refresh; where neither says, the
//! largest progressive mode, then the fastest; an interlaced one only
//! where there is no other ([`choose_mode`]).
//!
//! **The scale** is chosen from the monitor's physical density
//! ([`choose_scale`]): of the exact scales from 1 to 4 -- a whole number of
//! 120ths, as `wp_fractional_scale_v1` says a scale, that divides the
//! mode's width and height into whole logical pixels -- the one that brings
//! the density a person sees closest to a target, 135 pixels an inch for a
//! built-in panel, read from nearer, and 110 for a monitor on a desk.
//! Mutter picks a quarter step and then moves it until the logical size is
//! whole, a scale such as 1.50235 that `wp_fractional_scale_v1` cannot say:
//! a client then draws at 1.5, a pixel off the logical size, and the
//! compositor resamples its buffer. Every scale chosen here is said to the
//! client exactly and maps logical pixels onto the panel's without a
//! remainder. Closest is by ratio, not by difference, since what a person
//! sees is how much larger or smaller things are. A size the monitor
//! cannot be trusted for -- none, an aspect ratio written in its place, or
//! a density no monitor has -- leaves the scale at 1, as Mutter leaves it.
//!
//! **The monitor shown** is the built-in panel where the machine has one
//! connected, the first connected monitor in the device's order otherwise
//! ([`primary`]).
//!
<<<<<<< 0f483eae02:crates/atomos-compositor/src/monitor/mod.rs
//! **Who it is** and what it prefers are its EDID's, read by the one reader
//! of EDIDs ([`atomos_hardware::edid`], an Apache leaf the hardware test
//! harness reads a captured panel with too).
||||||| 9cf6fc58702b:crates/atomos-compositor/src/monitor/mod.rs
=======
//! ```
//! use atomos_monitor::{choose_scale, primary};
//!
//! // 27 inches of 3840x2160 on a desk (163 dpi): 1.5.
//! assert_eq!(choose_scale((3840, 2160), Some((597, 336)), false).in_120ths(), 180);
//! // The same panel built in is read from nearer: 1.2.
//! assert_eq!(choose_scale((3840, 2160), Some((597, 336)), true).in_120ths(), 144);
//! // The desktop is shown on the built-in panel, wherever it is connected.
//! assert_eq!(primary(&[false, true]), Some(1));
//! ```
>>>>>>> caa90019f4:crates/atomos-monitor/src/lib.rs

<<<<<<< 0f483eae02:crates/atomos-compositor/src/monitor/mod.rs
use atomos_hardware::edid::{Edid, Timing};
use atomos_wayland::output::Scale;
||||||| 9cf6fc58702b:crates/atomos-compositor/src/monitor/mod.rs
pub mod edid;

use atomos_wayland::output::Scale;
=======
#![forbid(unsafe_code)]

use atomos_display_scale::Scale;

pub mod arrangement;
pub mod configuration;
pub mod edid;
mod file;
pub mod layout;
pub mod places;
pub mod preference;
pub mod set;
pub mod settling;
pub mod trial;

/// Moves the entry at `at` of `list` to its front, as the most recently
/// used; nothing where there is none.
fn to_front<T>(list: &mut Vec<T>, at: Option<usize>) {
    if let Some(entry) = at.map(|at| list.remove(at)) {
        list.insert(0, entry);
    }
}
>>>>>>> caa90019f4:crates/atomos-monitor/src/lib.rs

/// A monitor connected to a connector: its connector, maker, product and
/// serial number. Two monitors alike in all but the connector are two
/// monitors. Which set of monitors a machine has is recognised from these
/// by [`set::recognise`], which leaves the connector out wherever the
/// maker, product and serial already tell a monitor apart (R22.41 as
/// decision 0341 amends it).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Identity {
    /// The connector's name, `eDP-1`: one place on the machine, a second
    /// device's connectors named with their device.
    pub connector: String,
    /// The maker's PNP ID, where the EDID says it.
    pub manufacturer: Option<String>,
    /// The maker's product code, where the EDID says it.
    pub product: Option<u16>,
    /// The serial number, as text where the EDID gives it so, as a number
    /// otherwise.
    pub serial: Option<String>,
}

impl Identity {
    /// The identity of a monitor on `connector` whose EDID is `edid`, where
    /// it could be read.
    #[must_use]
    pub fn of(connector: &str, edid: Option<&Edid>) -> Self {
        Self {
            connector: connector.to_owned(),
            manufacturer: edid.map(Edid::manufacturer),
            product: edid.map(Edid::product),
            serial: edid.and_then(|edid| {
                edid.serial_texts()
                    .into_iter()
                    .next()
                    .or_else(|| edid.serial().map(|serial| serial.to_string()))
            }),
        }
    }
}

/// A mode as the choice weighs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// The pixels across and down.
    pub size: (u16, u16),
    /// The refresh rate, in millihertz.
    pub refresh_millihertz: u32,
    /// Whether the monitor prefers it.
    pub preferred: bool,
    /// Whether a frame is two interlaced fields.
    pub interlaced: bool,
}

/// The index of the mode of `modes` a monitor is shown in: the
/// progressive mode the kernel marks preferred, the first where it marks
/// several; where it marks none, the one of `edid`'s preferred timing -- its
/// size, its interlacing, its refresh within a hertz --; where none is
/// that, the largest progressive mode, then the fastest; an interlaced one
/// only where there is no other, by the same rule. None for no modes.
#[must_use]
pub fn choose_mode(modes: &[Candidate], edid: Option<&Timing>) -> Option<usize> {
    let timed = |candidate: &Candidate| {
        edid.is_some_and(|timing| {
            candidate.size == (timing.horizontal_addressable, timing.frame_lines())
                && candidate.interlaced == timing.interlaced
                && candidate
                    .refresh_millihertz
                    .abs_diff(timing.refresh_millihertz())
                    <= 1000
        })
    };
    let rank = |candidate: &Candidate| {
        let (width, height) = candidate.size;
        (
            !candidate.interlaced,
            candidate.preferred,
            timed(candidate),
            u32::from(width) * u32::from(height),
            candidate.refresh_millihertz,
        )
    };
    // The earliest of equals: `max_by_key` keeps the last, so the list is
    // walked from its end.
    modes
        .iter()
        .enumerate()
        .rev()
        .max_by_key(|(_, candidate)| rank(candidate))
        .map(|(index, _)| index)
}

/// A built-in panel's target density, in pixels an inch: a laptop is read
/// from nearer than a monitor on a desk.
pub const BUILT_IN_DENSITY: f64 = 135.0;

/// A monitor on a desk's target density, in pixels an inch.
pub const DESK_DENSITY: f64 = 110.0;

/// The smallest logical area a scale may leave, Mutter's
/// `MINIMUM_LOGICAL_AREA`: a desktop's shell and windows need at least
/// this much room.
pub const MINIMUM_LOGICAL_AREA: u32 = 800 * 480;

/// The densities, in pixels an inch, no monitor has: a size below the
/// lower is a projector's or a television's that says a wall, one above
/// the upper a size that is no size.
const PLAUSIBLE_DENSITY: std::ops::RangeInclusive<f64> = 50.0..=1000.0;

/// The scales a monitor showing `size` pixels may be shown at: 1, and
/// each exact scale up to 4 ([`Scale::logical`]) that leaves a whole
/// logical size of at least [`MINIMUM_LOGICAL_AREA`], smallest first --
/// what the Displays page offers, and every scale [`choose_scale`] can
/// answer.
#[must_use]
pub fn offered_scales(size: (u32, u32)) -> Vec<Scale> {
    (Scale::ONE.in_120ths()..=Scale::LARGEST.in_120ths())
        .filter_map(Scale::from_120ths)
        .filter(|scale| {
            *scale == Scale::ONE
                || scale.logical(size).is_some_and(|(width, height)| {
                    u64::from(width) * u64::from(height) >= u64::from(MINIMUM_LOGICAL_AREA)
                })
        })
        .collect()
}

/// The scale a monitor of `size` pixels and `size_millimetres` is shown
/// at, `built_in` where it is the machine's own panel: of the exact scales
/// from 1 to 4 -- whole 120ths that leave its logical size whole -- that
/// leave at least [`MINIMUM_LOGICAL_AREA`], the one whose density a person
/// sees is closest by ratio to the target ([`BUILT_IN_DENSITY`],
/// [`DESK_DENSITY`]), the smaller of two as close; 1 where the size cannot
/// be trusted.
#[must_use]
pub fn choose_scale(
    size: (u16, u16),
    size_millimetres: Option<(u32, u32)>,
    built_in: bool,
) -> Scale {
    let Some(density) = density(size, size_millimetres) else {
        return Scale::ONE;
    };
    let target = if built_in {
        BUILT_IN_DENSITY
    } else {
        DESK_DENSITY
    };
    let mut best = (Scale::ONE, apart(density, target));
    for scale in offered_scales((u32::from(size.0), u32::from(size.1))) {
        let seen = density * 120.0 / f64::from(scale.in_120ths());
        let distance = apart(seen, target);
        if distance < best.1 {
            best = (scale, distance);
        }
    }
    best.0
}

/// How far apart two densities are by ratio: the larger over the smaller,
/// 1 for none -- as `|ln(one / other)|` orders them, without the C
/// library's `libm`.
fn apart(one: f64, other: f64) -> f64 {
    (one / other).max(other / one)
}

/// The length of a diagonal across `across` and `down`.
fn diagonal(across: f64, down: f64) -> f64 {
    across.mul_add(across, down * down).sqrt()
}

/// The density of a monitor of `size` pixels and `size_millimetres`, in
/// pixels an inch along its diagonal; none where the size is none, is an
/// aspect ratio written in its place (16 by 9 or by 10, in centimetres or
/// millimetres, as Mutter finds them), or gives a density no monitor has.
fn density(size: (u16, u16), size_millimetres: Option<(u32, u32)>) -> Option<f64> {
    let (across, down) = size_millimetres?;
    if matches!(
        (across, down),
        (0, _) | (_, 0) | (160, 90 | 100) | (16, 9 | 10)
    ) {
        return None;
    }
    let pixels = diagonal(f64::from(size.0), f64::from(size.1));
    let inches = diagonal(f64::from(across), f64::from(down)) / 25.4;
    Some(pixels / inches).filter(|density| PLAUSIBLE_DENSITY.contains(density))
}

/// The index of the monitor the desktop is shown on among `connected`,
/// each by whether it is built in, in the device's order: the first
/// built-in panel, the first monitor otherwise; none for none.
#[must_use]
pub fn primary(connected: &[bool]) -> Option<usize> {
    connected
        .iter()
        .position(|&built_in| built_in)
        .or_else(|| (!connected.is_empty()).then_some(0))
}

/// The monitor's tests, and the EDID the plan's tests describe a monitor by
/// (`tests::edid`).
#[cfg(test)]
pub(crate) mod tests {
    use atomos_hardware::edid::{Edid, HEADER, Timing, read};
    use proptest::prelude::{any, prop, proptest};

<<<<<<< 0f483eae02:crates/atomos-compositor/src/monitor/mod.rs
    use super::{Candidate, Identity, Scale, choose_mode, choose_scale, density, primary};
||||||| 9cf6fc58702b:crates/atomos-compositor/src/monitor/mod.rs
    use super::edid::{Edid, Timing};
    use super::{Candidate, Identity, Scale, choose_mode, choose_scale, density, primary};
=======
    use super::edid::{Edid, Timing};
    use super::{
        Candidate, Identity, Scale, choose_mode, choose_scale, density, offered_scales, primary,
    };
>>>>>>> caa90019f4:crates/atomos-monitor/src/lib.rs

    fn in_120ths(value: u32) -> Scale {
        Scale::from_120ths(value).expect("a scale")
    }

    /// A monitor's EDID, read: made by `manufacturer` (three capitals), its
    /// product `product` and serial number `serial`, its screen
    /// `centimetres` across and down, and in its first descriptors a
    /// display descriptor of each tag and text of `texts` -- `0xfc` its
    /// name, `0xff` its serial number as text, twelve characters at most.
    pub(crate) fn edid(
        manufacturer: [u8; 3],
        product: u16,
        serial: u32,
        centimetres: (u8, u8),
        texts: &[(u8, &str)],
    ) -> Edid {
        let mut block = [0_u8; 128];
        block[..8].copy_from_slice(&HEADER);
        // The letters' five bits each: `A` is 1.
        let [first, second, third] = manufacturer.map(|letter| u16::from(letter - b'A' + 1));
        block[8..10].copy_from_slice(&((first << 10) | (second << 5) | third).to_be_bytes());
        block[10..12].copy_from_slice(&product.to_le_bytes());
        block[12..16].copy_from_slice(&serial.to_le_bytes());
        // Structure 1.4.
        block[18..20].copy_from_slice(&[1, 4]);
        (block[21], block[22]) = centimetres;
        for (at, &(tag, text)) in texts.iter().enumerate() {
            let descriptor = &mut block[54 + 18 * at..72 + 18 * at];
            descriptor[3] = tag;
            descriptor[5..].fill(b' ');
            descriptor[5..5 + text.len()].copy_from_slice(text.as_bytes());
            descriptor[5 + text.len()] = b'\n';
        }
        let total = block[..127]
            .iter()
            .fold(0_u8, |total, &byte| total.wrapping_add(byte));
        block[127] = 0_u8.wrapping_sub(total);
        read(&block).expect("an EDID")
    }

    fn mode(width: u16, height: u16, hertz: u32, preferred: bool) -> Candidate {
        Candidate {
            size: (width, height),
            refresh_millihertz: hertz * 1000,
            preferred,
            interlaced: false,
        }
    }

    /// Verifies: REQ-DISPLAY-11. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_preferred_mode_is_shown_however_large_or_fast_the_others() {
        let modes = [
            mode(3840, 2160, 30, false),
            mode(1920, 1080, 60, true),
            mode(1920, 1080, 144, false),
            mode(1920, 1080, 60, true),
        ];
        assert_eq!(choose_mode(&modes, None), Some(1));
    }

    /// Verifies: REQ-DISPLAY-11. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn without_a_preferred_mode_the_largest_then_the_fastest_is_shown() {
        let modes = [
            mode(1280, 720, 60, false),
            mode(2560, 1440, 60, false),
            mode(2560, 1440, 75, false),
            mode(1920, 1200, 120, false),
        ];
        assert_eq!(choose_mode(&modes, None), Some(2));
        assert_eq!(choose_mode(&[], None), None);
    }

    /// Verifies: REQ-DISPLAY-11. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn without_the_kernel_s_mark_the_edid_s_preferred_timing_is_shown() {
        // 1920x1200 at 59.95 Hz: 154 MHz over 2080 by 1235.
        let native = Timing {
            pixel_clock: 15_400,
            horizontal_addressable: 1920,
            horizontal_blanking: 160,
            vertical_addressable: 1200,
            vertical_blanking: 35,
            interlaced: false,
        };
        assert_eq!(native.refresh_millihertz(), 59_950);
        let modes = [
            mode(2560, 1440, 60, false),
            mode(1920, 1200, 75, false),
            mode(1920, 1200, 60, false),
        ];
        assert_eq!(choose_mode(&modes, Some(&native)), Some(2));
        // The kernel's mark comes first; a timing of no mode is passed by.
        let marked = [mode(1920, 1200, 60, false), mode(1280, 1024, 60, true)];
        assert_eq!(choose_mode(&marked, Some(&native)), Some(1));
        let elsewhere = Timing {
            horizontal_addressable: 1024,
            ..native
        };
        assert_eq!(choose_mode(&modes, Some(&elsewhere)), Some(0));
        let interlaced = Timing {
            interlaced: true,
            ..native
        };
        assert_eq!(choose_mode(&modes, Some(&interlaced)), Some(0));
    }

    /// Verifies: REQ-DISPLAY-11. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn an_interlaced_mode_is_shown_only_where_there_is_no_other() {
        let interlaced = Candidate {
            interlaced: true,
            ..mode(1920, 1080, 60, true)
        };
        assert_eq!(
            choose_mode(&[interlaced, mode(720, 576, 50, false)], None),
            Some(1)
        );
        assert_eq!(choose_mode(&[interlaced], None), Some(0));
    }

    /// Verifies: REQ-DISPLAY-11. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn an_interlaced_preferred_timing_is_the_mode_of_its_two_fields_lines() {
        // 1080i at 60 fields a second: 540 lines a field, as the EDID
        // writes them; 1080 a mode, as the kernel counts them.
        let field = Timing {
            pixel_clock: 7425,
            horizontal_addressable: 1920,
            horizontal_blanking: 280,
            vertical_addressable: 540,
            vertical_blanking: 22,
            interlaced: true,
        };
        let interlaced = |width, height| Candidate {
            interlaced: true,
            ..mode(width, height, 60, false)
        };
        let modes = [interlaced(2560, 1440), interlaced(1920, 1080)];
        assert_eq!(choose_mode(&modes, Some(&field)), Some(1));
    }

    #[test]
    fn a_laptop_panel_is_scaled_to_about_135_pixels_an_inch() {
        // 14 inches of 1920x1080 is 158 dpi, which asks for 1.169: 1.2
        // (1600x900) is the nearest exact scale.
        assert_eq!(
            choose_scale((1920, 1080), Some((309, 174)), true),
            in_120ths(144)
        );
        // 13.3 inches of 2560x1600 (227 dpi) asks for 1.684: 1.5 leaves no
        // whole logical size, 1.667 does (1536x960).
        assert_eq!(
            choose_scale((2560, 1600), Some((286, 179)), true),
            in_120ths(200)
        );
        // 15.6 inches of 1920x1080 (142 dpi) stays at 1.
        assert_eq!(
            choose_scale((1920, 1080), Some((344, 194)), true),
            Scale::ONE
        );
        // 14 inches of 2880x1800 (242 dpi): 1.8 (1600x1000).
        assert_eq!(
            choose_scale((2880, 1800), Some((302, 189)), true),
            in_120ths(216)
        );
    }

    /// Verifies: REQ-DISPLAY-11. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_desk_monitor_is_scaled_to_about_110_pixels_an_inch() {
        // 27 inches: 2560x1440 (109 dpi) stays at 1, 3840x2160 (163 dpi)
        // is 1.5.
        assert_eq!(
            choose_scale((2560, 1440), Some((597, 336)), false),
            Scale::ONE
        );
        assert_eq!(
            choose_scale((3840, 2160), Some((597, 336)), false),
            in_120ths(180)
        );
        // 24 inches of 1920x1200 (94 dpi): below the target, never below 1.
        assert_eq!(
            choose_scale((1920, 1200), Some((518, 324)), false),
            Scale::ONE
        );
        // The same 4K panel built in is read from nearer: 1.2.
        assert_eq!(
            choose_scale((3840, 2160), Some((597, 336)), true),
            in_120ths(144)
        );
    }

    /// Verifies: REQ-DISPLAY-11. Technique: partition, boundary. Oracle: specification.
    /// The EDID QEMU 10.0.13 makes of a virtio GPU's head told a monitor
    /// of 1920x1200 on 300x190 mm (`org.qemu.Display1.Console.SetUIInfo`),
    /// as the guest's kernel hands it over (`/sys/class/drm/card*-Virtual-1/edid`):
    /// read on a build VM on 2026-12-25 by the desktop QEMU claim of a
    /// scale above 1 (atomos-cli's `acceptance::scaled`), which holds the
    /// machine's EDID to it byte for byte. The monitor is no model of a
    /// maker's: a density chosen so that its logical area at 1.5 is
    /// 1280x800, the size the apps' references at 1 are taken on.
    const QEMU_DENSE: &[u8] = include_bytes!(
        "../../../fuzz/corpus/read_edid/qemu-10.0.13-virtio-gpu-1920x1200-300x190.edid"
    );

    /// The test laptop's panel's EDID, its serial scrubbed (roadmap
    /// M22.186, captured by atomos-hardware-harness).
    const LAPTOP_PANEL: &[u8] =
        include_bytes!("../../../fuzz/corpus/read_edid/hp-elitebook-650-g10-panel.edid");

    /// The size a kernel says of a monitor by `edid`: its base block's
    /// whole centimetres (bytes 21 and 22), in millimetres.
    fn kernel_s(edid: &[u8]) -> (u32, u32) {
        (u32::from(edid[21]) * 10, u32::from(edid[22]) * 10)
    }

    #[test]
    fn the_monitor_qemu_makes_for_the_scaled_claim_is_shown_at_1_5() {
        // Requirement: the monitor of the desktop QEMU claim of a scale
        // above 1 is one this choice shows at 1.5, by its timing's size and
        // by the kernel's alike. Technique: the fixture QEMU made. Oracle:
        // 161.95 dpi along its diagonal, 1.5 the exact scale nearest 110
        // that leaves at least 800x480.
        let edid = read(QEMU_DENSE).expect("QEMU's EDID");
        let preferred = edid.preferred().expect("a preferred timing");
        let size = (preferred.horizontal_addressable, preferred.frame_lines());
        assert_eq!(size, (1920, 1200));
        assert_eq!(edid.size_millimetres(), Some((300, 190)));
        assert_eq!(kernel_s(QEMU_DENSE), (300, 190));
        assert_eq!(
            choose_scale(size, edid.size_millimetres(), false),
            in_120ths(180)
        );
    }

    #[test]
    fn the_test_laptop_s_panel_is_shown_at_1() {
        // Requirement: the test laptop's panel is shown at 1: no scale
        // above 1 runs there, and the QEMU claim is where one does.
        // Technique: the fixture captured. Oracle: 141.7 dpi by its
        // timing's 344x194 mm and 143.7 by the kernel's 34x19 cm, each
        // nearer 135 at 1 than at 1.25, the next exact scale.
        let edid = read(LAPTOP_PANEL).expect("the panel's EDID");
        let preferred = edid.preferred().expect("a preferred timing");
        let size = (preferred.horizontal_addressable, preferred.frame_lines());
        assert_eq!(size, (1920, 1080));
        assert_eq!(edid.size_millimetres(), Some((344, 194)));
        assert_eq!(kernel_s(LAPTOP_PANEL), (340, 190));
        for millimetres in [edid.size_millimetres(), Some(kernel_s(LAPTOP_PANEL))] {
            assert_eq!(choose_scale(size, millimetres, true), Scale::ONE);
        }
    }

    #[test]
    fn a_scale_never_leaves_less_than_800_by_480_logical_pixels() {
        // A small, dense panel: 1280x800 on 100 by 62 millimetres is 326
        // dpi, which asks for 2.4, but 1.6 (800x500) is the most that
        // leaves the minimum.
        assert_eq!(
            choose_scale((1280, 800), Some((100, 62)), true),
            in_120ths(192)
        );
    }

    /// Verifies: REQ-DISPLAY-11. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_size_that_cannot_be_trusted_leaves_the_scale_at_one() {
        for size in [
            None,
            Some((0, 174)),
            Some((309, 0)),
            Some((160, 90)),
            Some((160, 100)),
            Some((16, 9)),
            Some((16, 10)),
            // A projector's wall, and a size of no monitor.
            Some((3000, 2000)),
            Some((1, 1)),
        ] {
            assert_eq!(
                choose_scale((3840, 2160), size, true),
                Scale::ONE,
                "{size:?}"
            );
        }
        assert_eq!(density((1920, 1080), Some((16, 9))), None);
    }

    /// Verifies: REQ-DISPLAY-11. Technique: boundary. Oracle: specification.
    #[test]
    fn the_scales_offered_are_1_and_each_exact_one_leaving_the_minimum() {
        let offered = |size| -> Vec<u32> {
            offered_scales(size)
                .into_iter()
                .map(Scale::in_120ths)
                .collect()
        };
        // 1600x1000 at 2 is 800x500; at 2.083 (250 120ths) it is 768x480,
        // whole but below the minimum, as is every larger exact scale; at
        // 1.067 (128) it is not whole.
        assert_eq!(offered((1600, 1000)), [120, 125, 150, 160, 192, 200, 240]);
        // A size below the minimum keeps 1 alone.
        assert_eq!(offered((640, 480)), [120]);
    }

    /// Verifies: REQ-DISPLAY-3. Technique: partition. Oracle: specification.
    #[test]
    fn the_built_in_panel_is_shown_first_and_the_first_monitor_otherwise() {
        assert_eq!(primary(&[false, true, true]), Some(1));
        assert_eq!(primary(&[false, false]), Some(0));
        assert_eq!(primary(&[]), None);
    }

    /// Verifies: REQ-DISPLAY-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_monitor_is_identified_by_its_connector_maker_product_and_serial() {
        let named = (0xfc, "DELL U2720Q");
        let numbered = Identity::of(
            "DP-1",
            Some(&edid(*b"DEL", 0xa0b1, 808, (60, 34), &[named])),
        );
        assert_eq!(numbered.serial.as_deref(), Some("808"));
        assert_eq!(numbered.manufacturer.as_deref(), Some("DEL"));
        assert_eq!(numbered.product, Some(0xa0b1));
        // The serial as text, where a descriptor gives it, before the number.
        let texted = edid(*b"DEL", 0xa0b1, 808, (60, 34), &[named, (0xff, "CN0X1")]);
        let other = Identity::of("DP-2", Some(&texted));
        assert_eq!(other.serial.as_deref(), Some("CN0X1"));
        assert_ne!(numbered, other);
        let unknown = Identity::of("HDMI-A-1", None);
        assert_eq!(
            (unknown.manufacturer, unknown.product, unknown.serial),
            (None, None, None)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-DISPLAY-11. Technique: property. Oracle: invariant.
        #[test]
        fn every_scale_chosen_leaves_a_whole_logical_size_of_the_minimum_area(
            width in 640_u16..8000,
            height in 480_u16..5000,
            across in prop::option::of((0_u32..2000, 0_u32..2000)),
            built_in in any::<bool>(),
        ) {
            let scale = choose_scale((width, height), across, built_in).in_120ths();
            assert!((120..=480).contains(&scale));
            if scale != 120 {
                let (width, height) = (u32::from(width) * 120, u32::from(height) * 120);
                assert_eq!((width % scale, height % scale), (0, 0));
                assert!((width / scale) * (height / scale) >= 800 * 480);
            }
        }
    }
}
