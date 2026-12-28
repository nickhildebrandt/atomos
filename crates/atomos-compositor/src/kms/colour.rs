// SPDX-License-Identifier: GPL-3.0-or-later

//! A monitor's colour step (decision 0430): every surface is composed in
//! sRGB, and a panel whose primaries are not sRGB's shows it too saturated
//! where its gamut is wider, too pale where it is narrower. The step maps
//! the composed frame onto the panel's own primaries on the card, by the
//! CRTC's colour pipeline -- `DEGAMMA_LUT` takes sRGB's transfer off,
//! `CTM` maps linear sRGB onto the panel's primaries, `GAMMA_LUT` puts the
//! transfer back -- as the kernel's KMS colour management describes those
//! properties (`drm_crtc_enable_color_mgmt`, "Color Management Properties"
//! in the kernel's DRM documentation), at no cost to a frame. Where the
//! CRTC has not the whole pipeline -- amdgpu gives a CRTC of its DCE
//! display engines, every GCN card before Raven's, no `DEGAMMA_LUT` -- or
//! the device refuses it, the frame is composed into a canvas and drawn
//! onto the panel's primaries by a pass of the same arithmetic on the card
//! (`atomos_graphics::Frame::draw_mapped`), a frame's read and write more.
//! The person sets nothing.
//!
//! The matrix is atomos-colour's, sRGB's primaries onto the panel's, its
//! white adapted by Bradford, so that RGB one stays the panel's white and
//! every grey stays the grey it is: a grey's three channels go through the
//! same transfer each way, and the matrix's rows each add up to one.
//! Only chromaticities move.
//!
//! Out of gamut: onto a wider panel nothing is: every sRGB colour lies
//! inside its gamut (atomos-colour's test of sRGB's cube onto Display P3
//! and BT.2020). Onto a narrower one -- the test laptop's -- a colour
//! outside its gamut is clipped channel by channel at nought and one,
//! where the CRTC's fixed-point pipeline clamps it before `GAMMA_LUT`; a
//! perceptual mapping of what lies outside would need a three-dimensional
//! table, which the CRTC's properties have not.
//!
//! What a panel says of itself may be wrong. A panel is mapped only where
//! its EDID's colours read, state one gamut and that gamut is one a
//! display can have (atomos-colour's plausibility); a panel at sRGB's
//! primaries within the EDID's own precision, or one that declares sRGB
//! its default colour space, is shown as drawn. Every other case is shown
//! as drawn too, with its reason said once: detect and warn, never a wrong
//! mapping (D-20261223-0423-2).

use atomos_colour::gamut::{Chromaticity, Implausible, Matrix, Primaries};
use atomos_hardware::edid::{Disagreeing, Edid, Gamut, Unread};
use atomos_journal::message::compositor::{
    COMPOSITOR_MONITOR_COLOURS_AS_DRAWN, COMPOSITOR_MONITOR_COLOURS_BY_COMPOSITION,
    COMPOSITOR_MONITOR_COLOURS_MAPPED,
};
use atomos_journal::{Priority, Said};

/// How far each coordinate of a panel may lie from sRGB's for the panel
/// to be sRGB's: one step of the EDID base block's ten-bit fields, which
/// round sRGB's coordinates by up to half a step, a maker's floor by up
/// to one.
pub const AT_SRGB: f64 = 1.0 / 1024.0;

/// How far each coordinate of the primaries of a panel that declares sRGB
/// its default colour space may lie from sRGB's and still be sRGB as
/// measured: the plus or minus 0.03 panel makers' data sheets give their
/// chromaticities. E-EDID 1.4 (section 3.6.4, the feature support byte's
/// bit 2) has the colour characteristics be sRGB's where the bit is set;
/// primaries further off contradict it.
pub const SRGB_AS_MEASURED: f64 = 0.03;

/// A CRTC's colour pipeline, where it has the whole of it: `DEGAMMA_LUT`
/// and `GAMMA_LUT` with their sizes, and `CTM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pipeline {
    /// The entries of its `DEGAMMA_LUT` (`DEGAMMA_LUT_SIZE`).
    pub degamma: u32,
    /// The entries of its `GAMMA_LUT` (`GAMMA_LUT_SIZE`).
    pub gamma: u32,
}

/// A CRTC's colour properties, in the order the pipeline applies them.
pub const PROPERTIES: [&str; 3] = ["DEGAMMA_LUT", "CTM", "GAMMA_LUT"];

/// Which of [`PROPERTIES`] a CRTC has, in their order: each one it has, a
/// modeset sets -- to its head's table, or off, so that nothing another
/// program left stays, also where the CRTC has not the whole pipeline.
pub type Present = [bool; 3];

/// Which of its colour properties a CRTC whose properties' values `value`
/// names has.
pub fn present(value: impl Fn(&str) -> Option<u64>) -> Present {
    PROPERTIES.map(|name| value(name).is_some())
}

/// The colour pipeline of a CRTC whose properties' values `value` names:
/// its `CTM`, `DEGAMMA_LUT` and `GAMMA_LUT` with each table's size, of
/// some entries; none where any is missing.
pub fn pipeline(value: impl Fn(&str) -> Option<u64>) -> Option<Pipeline> {
    let entries = |name: &str| {
        value(name)
            .and_then(|size| u32::try_from(size).ok())
            .filter(|&size| size > 0)
    };
    let whole = present(&value).into_iter().all(|has| has);
    whole.then_some(()).and_then(|()| {
        Some(Pipeline {
            degamma: entries("DEGAMMA_LUT_SIZE")?,
            gamma: entries("GAMMA_LUT_SIZE")?,
        })
    })
}

/// What is done to a head's colours.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Step {
    /// Linear sRGB is mapped onto the panel's primaries by the matrix.
    Mapped {
        /// The panel's gamut, as atomos-colour reads it.
        panel: Primaries,
        /// The matrix of linear sRGB to the panel's linear RGB.
        matrix: Matrix,
        /// What maps it.
        by: By,
    },
    /// Shown as it is drawn, and why.
    Unmapped(Unmapped),
}

/// What maps a head's colours.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum By {
    /// Its CRTC's pipeline, as the display engine scans the frame out.
    Crtc(Pipeline),
    /// A pass over every frame composed, on the card.
    Composition,
}

impl Step {
    /// Whether its head's CRTC maps it.
    #[must_use]
    pub fn on_the_crtc(&self) -> bool {
        matches!(
            self,
            Self::Mapped {
                by: By::Crtc(_),
                ..
            }
        )
    }

    /// The matrix a pass of the composition maps its head's frames by, in
    /// the renderer's floats; none where no pass maps them.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a coefficient of a matrix between plausible gamuts is at most two (atomos_colour::gamut::MOST_COEFFICIENT), which f32 holds to its precision"
    )]
    #[must_use]
    pub fn composed(&self) -> Option<[[f32; 3]; 3]> {
        match self {
            Self::Mapped {
                matrix,
                by: By::Composition,
                ..
            } => Some(matrix.map(|row| row.map(|coefficient| coefficient as f32))),
            _ => None,
        }
    }
}

/// Why a head's colours are shown as drawn.
#[derive(Debug, Clone, Copy, PartialEq, thiserror::Error)]
pub enum Unmapped {
    /// It has no EDID that reads.
    #[error("it has no EDID that reads")]
    NoEdid,
    /// Its EDID's colours do not read.
    #[error("its EDID's colours do not read: {0}")]
    Unread(Unread),
    /// It declares sRGB its default colour space.
    #[error("it declares sRGB its default colour space")]
    SrgbDefault,
    /// It declares sRGB its default colour space, and states primaries,
    /// these, further from sRGB's than a panel measures
    /// ([`SRGB_AS_MEASURED`]): its EDID contradicts itself.
    #[error(
        "it declares sRGB its default colour space, which its primaries contradict: {}",
        figures(.0)
    )]
    SrgbContradicted(Primaries),
    /// Its primaries, these, are sRGB's within the EDID's precision.
    #[error("its primaries are sRGB's within a ten-bit step: {}", figures(.0))]
    AtSrgb(Primaries),
    /// Its EDID states two gamuts.
    #[error("{0}")]
    Disagreeing(Disagreeing),
    /// Its EDID's gamut is none a display can have.
    #[error("its EDID's gamut is implausible: {0}")]
    Implausible(Implausible),
}

impl Unmapped {
    /// Whether it is said as a warning: a display or a device that says
    /// something wrong, rather than one with nothing to map.
    #[must_use]
    pub fn is_a_fault(&self) -> bool {
        !matches!(self, Self::NoEdid | Self::SrgbDefault | Self::AtSrgb(_))
    }
}

/// The gamut an EDID's `gamut` states, as atomos-colour's primaries.
#[must_use]
pub fn primaries(gamut: &Gamut) -> Primaries {
    let point = |[x, y]: [u16; 2]| Chromaticity {
        x: f64::from(x) / f64::from(gamut.denominator),
        y: f64::from(y) / f64::from(gamut.denominator),
    };
    Primaries {
        red: point(gamut.red),
        green: point(gamut.green),
        blue: point(gamut.blue),
        white: point(gamut.white),
    }
}

/// The step of a panel of `edid` on a CRTC of `pipeline`.
#[must_use]
pub fn step(edid: Option<&Edid>, pipeline: Option<Pipeline>) -> Step {
    let Some(edid) = edid else {
        return Step::Unmapped(Unmapped::NoEdid);
    };
    let colour = match edid.colour() {
        Ok(colour) => colour,
        Err(unread) => return Step::Unmapped(Unmapped::Unread(unread)),
    };
    if colour.srgb_default {
        return Step::Unmapped(match colour.gamut() {
            Ok(gamut) if !primaries(&gamut).within(&Primaries::SRGB, SRGB_AS_MEASURED) => {
                Unmapped::SrgbContradicted(primaries(&gamut))
            }
            _ => Unmapped::SrgbDefault,
        });
    }
    let panel = match colour.gamut() {
        Ok(gamut) => primaries(&gamut),
        Err(disagreeing) => return Step::Unmapped(Unmapped::Disagreeing(disagreeing)),
    };
    let matrix = match Primaries::SRGB.matrix_to(&panel) {
        Ok(matrix) => matrix,
        Err(implausible) => return Step::Unmapped(Unmapped::Implausible(implausible)),
    };
    if panel.within(&Primaries::SRGB, AT_SRGB) {
        return Step::Unmapped(Unmapped::AtSrgb(panel));
    }
    Step::Mapped {
        panel,
        matrix,
        by: pipeline.map_or(By::Composition, By::Crtc),
    }
}

/// The line said of the step of the monitor `name`, once as it comes to be
/// shown or its step changes: its gamut's figures where it is mapped, the
/// reason where not.
#[must_use]
pub fn said(name: &str, step: &Step) -> Said {
    match step {
        Step::Mapped { panel, by, .. } => (
            Priority::Info,
            &COMPOSITOR_MONITOR_COLOURS_MAPPED,
            format!(
                "{name}: sRGB is mapped onto the panel's primaries {}: {}",
                match by {
                    By::Crtc(_) => "by its CRTC",
                    By::Composition =>
                        "by a pass over each frame, its CRTC having no colour pipeline",
                },
                figures(panel)
            ),
        ),
        Step::Unmapped(why) => (
            if why.is_a_fault() {
                Priority::Warning
            } else {
                Priority::Info
            },
            &COMPOSITOR_MONITOR_COLOURS_AS_DRAWN,
            format!("{name}: its colours are shown as drawn: {why}"),
        ),
    }
}

/// A gamut's figures as the journal says them: each corner's x and y, to
/// four places.
fn figures(primaries: &Primaries) -> String {
    let point = |point: Chromaticity| format!("{:.4} {:.4}", point.x, point.y);
    format!(
        "red {}, green {}, blue {}, white {}",
        point(primaries.red),
        point(primaries.green),
        point(primaries.blue),
        point(primaries.white)
    )
}

/// The line said of the monitor `name` whose CRTC's colour pipeline the
/// device refused in a test commit: its colours are mapped by a pass of
/// the composition from then on.
#[must_use]
pub fn refused(name: &str) -> Said {
    (
        Priority::Warning,
        &COMPOSITOR_MONITOR_COLOURS_BY_COMPOSITION,
        format!(
            "{name}: the device refused its CRTC's colour matrix and tables; sRGB is mapped onto the panel's primaries by a pass over each frame"
        ),
    )
}

/// sRGB's transfer taken off an encoded value from nought to one
/// (IEC 61966-2-1:1999).
///
/// A copy of the curve among the processor's others (`atomos-resample`'s
/// `transfer`, `atomos-image-viewer-model`'s `colour` and more):
/// 05-srgbonce gives the curve its one home and moves this copy and
/// [`encoded`] onto it.
fn decoded(encoded: f64) -> f64 {
    if encoded <= 0.040_45 {
        encoded / 12.92
    } else {
        ((encoded + 0.055) / 1.055).powf(2.4)
    }
}

/// sRGB's transfer put back on linear light from nought to one
/// (IEC 61966-2-1:1999); a copy as [`decoded`] is.
fn encoded(linear: f64) -> f64 {
    if linear <= 0.003_130_8 {
        linear * 12.92
    } else {
        1.055 * linear.powf(1.0 / 2.4) - 0.055
    }
}

/// A table of `entries` entries, each `curve` of its place from nought to
/// one, uniformly sampled, as `struct drm_color_lut`s: red, green and blue
/// the same sixteen-bit value, and a reserved sixteen bits of nought.
fn table(entries: u32, curve: fn(f64) -> f64) -> Vec<u8> {
    let last = f64::from(entries.saturating_sub(1).max(1));
    (0..entries)
        .flat_map(|entry| {
            let value = curve(f64::from(entry) / last).clamp(0.0, 1.0);
            let sample = sixteen_bits(value).to_le_bytes();
            [sample, sample, sample, [0, 0]].concat()
        })
        .collect()
}

/// `value`, from nought to one, as a sixteen-bit sample, rounded.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a value from nought to one times 65535 is within u16"
)]
fn sixteen_bits(value: f64) -> u16 {
    (value * 65_535.0).round() as u16
}

/// The `DEGAMMA_LUT` of a pipeline of `entries`: sRGB's transfer taken off.
#[must_use]
pub fn degamma(entries: u32) -> Vec<u8> {
    table(entries, decoded)
}

/// The `GAMMA_LUT` of a pipeline of `entries`: sRGB's transfer put back.
#[must_use]
pub fn gamma(entries: u32) -> Vec<u8> {
    table(entries, encoded)
}

/// The `CTM` of `matrix`, a `struct drm_color_ctm`: nine coefficients by
/// rows, each in S31.32 sign and magnitude -- not two's complement --, as
/// the kernel's uAPI says.
#[must_use]
pub fn ctm(matrix: &Matrix) -> Vec<u8> {
    matrix
        .iter()
        .flatten()
        .flat_map(|&coefficient| fixed(coefficient).to_le_bytes())
        .collect()
}

/// `value` in S31.32 sign and magnitude: the sign the top bit, the
/// magnitude's 31 whole bits and 32 of fraction below it, rounded; a
/// magnitude past the format's saturates.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a float's cast to u64 saturates, and the magnitude is held below the sign after it"
)]
fn fixed(value: f64) -> u64 {
    const SIGN: u64 = 1 << 63;
    let magnitude = ((value.abs() * 4_294_967_296.0).round() as u64).min(SIGN - 1);
    if value.is_sign_negative() && magnitude != 0 {
        SIGN | magnitude
    } else {
        magnitude
    }
}

#[cfg(test)]
mod tests {
    use atomos_colour::gamut::{Implausible, Primaries, apply};
    use atomos_hardware::edid::{self, Disagreeing, Edid, Gamut, Unread};
    use atomos_journal::Priority;
    use atomos_journal::message::compositor::{
        COMPOSITOR_MONITOR_COLOURS_AS_DRAWN, COMPOSITOR_MONITOR_COLOURS_BY_COMPOSITION,
        COMPOSITOR_MONITOR_COLOURS_MAPPED,
    };
    use proptest::prelude::{prop_assert, proptest};

    use super::{
        By, Pipeline, Step, Unmapped, ctm, decoded, encoded, fixed, pipeline, present, primaries,
        refused, said, step, table,
    };

    /// The fuzz corpus's EDID of `name`.
    fn corpus_bytes(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/../../fuzz/corpus/read_edid/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(&path).expect("a corpus file")
    }

    /// The fuzz corpus's EDID of `name`, read.
    fn corpus(name: &str) -> Edid {
        edid::read(&corpus_bytes(name)).expect("an EDID")
    }

    /// A pipeline as the test laptop's i915 names its sizes.
    const PIPELINE: Pipeline = Pipeline {
        degamma: 131,
        gamma: 1024,
    };

    /// The test laptop's EDID, its base block stating the gamut of
    /// `fields` -- in 1024ths, red x first and white y last: each field's
    /// eight high bits in bytes 27 to 34, its two low bits packed into
    /// bytes 25 and 26 -- and sRGB its default colour space where
    /// `srgb_default` says so, its checksum made anew.
    fn stating(fields: [u16; 8], srgb_default: bool) -> Edid {
        let mut bytes = corpus_bytes("hp-elitebook-650-g10-panel.edid");
        for (at, field) in fields.iter().enumerate() {
            bytes[27 + at] = u8::try_from(field >> 2).expect("a ten-bit field");
        }
        let low = |from: usize| {
            fields[from..from + 4]
                .iter()
                .fold(0_u16, |packed, field| (packed << 2) | (field & 0b11))
                .to_le_bytes()[0]
        };
        bytes[25] = low(0);
        bytes[26] = low(4);
        if srgb_default {
            bytes[24] |= 0x04;
        } else {
            bytes[24] &= !0x04;
        }
        let total = bytes[..127]
            .iter()
            .fold(0_u8, |total, &byte| total.wrapping_add(byte));
        bytes[127] = total.wrapping_neg();
        edid::read(&bytes).expect("an EDID")
    }

    /// Verifies: REQ-DISPLAY-13. Technique: partition. Oracle: invariant.
    /// A wide panel and a narrow one mapped from their EDIDs, on a CRTC with
    /// the whole pipeline. Atomos-colour's matrix, itself held to
    /// colour-science.
    #[test]
    fn a_panel_not_at_srgb_s_primaries_is_mapped_by_its_crtc() {
        let studio = corpus("apple-studio-display-appae3a.edid");
        let mapped = step(Some(&studio), Some(PIPELINE));
        let Step::Mapped { panel, matrix, by } = mapped else {
            panic!("the Studio Display is mapped");
        };
        assert_eq!(by, By::Crtc(PIPELINE));
        assert!(mapped.on_the_crtc());
        assert_eq!(mapped.composed(), None);
        assert_eq!(
            Some(matrix),
            Primaries::SRGB.matrix_to(&panel).ok(),
            "sRGB onto its own primaries"
        );
        // White stays white.
        for channel in apply(&matrix, [1.0; 3]) {
            assert!((channel - 1.0).abs() < 1e-12);
        }
        let laptop = corpus("hp-elitebook-650-g10-panel.edid");
        assert!(matches!(
            step(Some(&laptop), Some(PIPELINE)),
            Step::Mapped { .. }
        ));
        let (priority, message, line) = said("eDP-1", &step(Some(&laptop), Some(PIPELINE)));
        assert_eq!(priority, Priority::Info);
        assert_eq!(message, &COMPOSITOR_MONITOR_COLOURS_MAPPED);
        assert_eq!(
            line,
            "eDP-1: sRGB is mapped onto the panel's primaries by its CRTC: red 0.5752 0.3457, \
             green 0.3467 0.5723, blue 0.1582 0.1172, white 0.3135 0.3291"
        );
        // A CRTC without the whole pipeline: a pass of the composition,
        // by the same matrix in the renderer's floats.
        let composed = step(Some(&laptop), None);
        assert!(!composed.on_the_crtc());
        let Step::Mapped { matrix, by, .. } = composed else {
            panic!("the laptop's panel is mapped");
        };
        assert_eq!(by, By::Composition);
        let floats = composed.composed().expect("a pass");
        for (row, values) in floats.iter().enumerate() {
            for (column, value) in values.iter().enumerate() {
                assert!((f64::from(*value) - matrix[row][column]).abs() < 1e-6);
            }
        }
        assert_eq!(
            said("eDP-1", &composed).2,
            "eDP-1: sRGB is mapped onto the panel's primaries by a pass over each frame, its CRTC \
             having no colour pipeline: red 0.5752 0.3457, green 0.3467 0.5723, blue 0.1582 \
             0.1172, white 0.3135 0.3291"
        );
        assert_eq!(
            refused("eDP-1"),
            (
                Priority::Warning,
                &COMPOSITOR_MONITOR_COLOURS_BY_COMPOSITION,
                String::from(
                    "eDP-1: the device refused its CRTC's colour matrix and tables; sRGB is \
                     mapped onto the panel's primaries by a pass over each frame"
                )
            )
        );
        assert_eq!(Step::Unmapped(Unmapped::NoEdid).composed(), None);
    }

    /// Verifies: REQ-DISPLAY-13. Technique: decision-table. Oracle: specification.
    /// Every panel shown as drawn, and why; detect and warn.
    #[test]
    fn a_panel_that_needs_no_mapping_or_cannot_have_one_is_shown_as_drawn_with_its_reason() {
        let qemu = corpus("qemu-10.0.13-virtio-gpu-1920x1200-300x190.edid");
        let disagreeing = corpus("displayid-2-states-another-gamut.edid");
        let srgb = stating([655, 338, 307, 614, 154, 61, 320, 337], false);
        let zero = stating([0; 8], false);
        // A byte of the extension changed.
        let mut broken = corpus_bytes("displayid-2-states-another-gamut.edid");
        broken[128 + 20] ^= 1;
        let unread = edid::read(&broken).expect("an EDID");
        // sRGB declared: of primaries within the data sheets' 0.03 of
        // sRGB's, as measured, it is sRGB; of Display P3's, which lie
        // 0.04 off, the EDID contradicts itself.
        let measured = stating([675, 318, 279, 635, 133, 36, 320, 337], true);
        let p3 = stating([696, 328, 271, 707, 154, 61, 320, 337], true);
        let cases = [
            (None, Some(PIPELINE), Unmapped::NoEdid, false),
            (
                Some(&unread),
                Some(PIPELINE),
                Unmapped::Unread(Unread::Checksum(1)),
                true,
            ),
            (Some(&qemu), Some(PIPELINE), Unmapped::SrgbDefault, false),
            (
                Some(&measured),
                Some(PIPELINE),
                Unmapped::SrgbDefault,
                false,
            ),
            (
                Some(&p3),
                Some(PIPELINE),
                Unmapped::SrgbContradicted(primaries(&Gamut {
                    red: [696, 328],
                    green: [271, 707],
                    blue: [154, 61],
                    white: [320, 337],
                    denominator: 1024,
                })),
                true,
            ),
            (
                Some(&srgb),
                Some(PIPELINE),
                Unmapped::AtSrgb(primaries(&Gamut {
                    red: [655, 338],
                    green: [307, 614],
                    blue: [154, 61],
                    white: [320, 337],
                    denominator: 1024,
                })),
                false,
            ),
            (
                Some(&disagreeing),
                Some(PIPELINE),
                Unmapped::Disagreeing(Disagreeing),
                true,
            ),
            (
                Some(&zero),
                Some(PIPELINE),
                Unmapped::Implausible(Implausible::Point(atomos_colour::gamut::Corner::Red)),
                true,
            ),
        ];
        for (edid, pipeline, why, fault) in cases {
            assert_eq!(step(edid, pipeline), Step::Unmapped(why), "{why}");
            let (priority, message, line) = said("eDP-1", &Step::Unmapped(why));
            assert_eq!(message, &COMPOSITOR_MONITOR_COLOURS_AS_DRAWN, "{why}");
            assert_eq!(
                priority,
                if fault {
                    Priority::Warning
                } else {
                    Priority::Info
                }
            );
            assert_eq!(
                line,
                format!("eDP-1: its colours are shown as drawn: {why}")
            );
        }
        assert_eq!(
            Unmapped::AtSrgb(Primaries::SRGB).to_string(),
            "its primaries are sRGB's within a ten-bit step: red 0.6400 0.3300, green 0.3000 0.6000, blue 0.1500 0.0600, white 0.3127 0.3290"
        );
        assert_eq!(
            Unmapped::SrgbContradicted(Primaries::DISPLAY_P3).to_string(),
            "it declares sRGB its default colour space, which its primaries contradict: red \
             0.6800 0.3200, green 0.2650 0.6900, blue 0.1500 0.0600, white 0.3127 0.3290"
        );
        assert_eq!(
            Unmapped::Implausible(Implausible::White).to_string(),
            "its EDID's gamut is implausible: its white lies outside the triangle of its primaries"
        );
    }

    /// Verifies: REQ-DISPLAY-13. Technique: partition. Oracle: specification.
    /// A CRTC's pipeline read from its properties. (the kernel's colour
    /// management properties).
    #[test]
    fn a_crtc_has_a_pipeline_only_with_its_matrix_both_tables_and_their_sizes() {
        let whole = |name: &str| match name {
            "CTM" | "DEGAMMA_LUT" | "GAMMA_LUT" => Some(0),
            "DEGAMMA_LUT_SIZE" => Some(33),
            "GAMMA_LUT_SIZE" => Some(1024),
            _ => None,
        };
        assert_eq!(
            pipeline(whole),
            Some(Pipeline {
                degamma: 33,
                gamma: 1024
            })
        );
        assert_eq!(present(whole), [true; 3]);
        // A gamma table alone, as many drivers have: no pipeline.
        assert_eq!(
            pipeline(|name: &str| (name != "CTM").then(|| whole(name)).flatten()),
            None
        );
        // A matrix and a gamma table, as amdgpu's display engines before
        // DCN have: no pipeline, the two present to be set off.
        let without_degamma = |name: &str| (name != "DEGAMMA_LUT").then(|| whole(name)).flatten();
        assert_eq!(pipeline(without_degamma), None);
        assert_eq!(present(without_degamma), [false, true, true]);
        assert_eq!(present(|_: &str| None), [false; 3]);
        assert_eq!(
            pipeline(|name: &str| if name == "DEGAMMA_LUT_SIZE" {
                Some(0)
            } else {
                whole(name)
            }),
            None
        );
        assert_eq!(
            pipeline(|name: &str| if name == "GAMMA_LUT_SIZE" {
                None
            } else {
                whole(name)
            }),
            None
        );
    }

    /// Verifies: REQ-DISPLAY-13. Technique: boundary. Oracle: specification.
    /// The CTM's coefficients as the kernel reads them. (`struct
    /// drm_color_ctm`, S31.32 sign and magnitude).
    #[test]
    fn a_coefficient_is_s31_32_in_sign_and_magnitude() {
        assert_eq!(fixed(1.0), 1 << 32);
        assert_eq!(fixed(-1.0), (1 << 63) | (1 << 32));
        assert_eq!(fixed(0.5), 1 << 31);
        assert_eq!(fixed(-0.0), 0);
        assert_eq!(fixed(-0.25), (1 << 63) | (1 << 30));
        assert_eq!(fixed(1e30), (1 << 63) - 1);
        let identity = ctm(&[[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]]);
        assert_eq!(identity.len(), 72);
        assert_eq!(identity[..8], (1_u64 << 32).to_le_bytes());
        assert_eq!(identity[8..16], [0; 8]);
    }

    /// Verifies: REQ-DISPLAY-13. Technique: boundary. Oracle: specification.
    /// The tables of sRGB's transfer. (IEC 61966-2-1:1999; `struct
    /// drm_color_lut`).
    #[test]
    fn the_tables_take_srgb_s_transfer_off_and_put_it_back() {
        // The two pieces meet at the standard's break points.
        assert!((decoded(0.040_45) - 0.040_45 / 12.92).abs() < 1e-15);
        assert!((encoded(decoded(0.5)) - 0.5).abs() < 1e-12);
        assert!((decoded(0.5) - 0.214_041_140_482_232_55).abs() < 1e-12);
        assert!((encoded(0.002) - 0.025_84).abs() < 1e-12);
        let degamma = table(3, decoded);
        assert_eq!(degamma.len(), 24);
        // Nought, a half (sRGB's 0.5 is 0.2140 of linear light: 14027 of
        // 65535) and one, each red, green, blue the same, reserved nought.
        let entry = |at: usize| u16::from_le_bytes([degamma[at * 8], degamma[at * 8 + 1]]);
        assert_eq!([entry(0), entry(1), entry(2)], [0, 14_027, 65_535]);
        assert_eq!(degamma[8..16], [0xcb, 0x36, 0xcb, 0x36, 0xcb, 0x36, 0, 0]);
        // A table of one entry is its curve at nought.
        assert_eq!(table(1, encoded), [0; 8]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DISPLAY-13. Technique: property. Oracle: invariant.
        /// A panel at sRGB's primaries gets no transform. Any base block whose
        /// every field is one of the two 1024ths within a step of sRGB's
        /// coordinate is shown as drawn.
        #[test]
        fn a_panel_at_srgb_s_primaries_is_shown_as_drawn(
            moves in proptest::array::uniform8(0_u16..=1),
        ) {
            // The lower of the two fields within a step of each of sRGB's
            // coordinates, red x first, white y last.
            let lower: [u16; 8] = [655, 337, 307, 614, 153, 61, 320, 336];
            let fields: [u16; 8] = std::array::from_fn(|index| lower[index] + moves[index]);
            let edid = stating(fields, false);
            prop_assert!(matches!(
                step(Some(&edid), Some(PIPELINE)),
                Step::Unmapped(Unmapped::AtSrgb(_))
            ));
        }
    }
}
