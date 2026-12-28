// SPDX-License-Identifier: Apache-2.0

//! HDR content shown on an ordinary display: the one mapping of a PQ or an
//! HLG signal into the light of a display without HDR (decision 0430;
//! D-20261227-1526-28: HDR content shown rightly, HDR output out).
//!
//! The transfer functions are the standards': SMPTE ST 2084's PQ, as
//! ITU-R BT.2100-2 Table 4 gives it, and BT.2100-2 Table 5's HLG with its
//! OOTF, an HLG signal shown on BT.2100's reference display of
//! [`HLG_REFERENCE_PEAK`] (Report ITU-R BT.2446-1 section 6.1.1). Both give
//! display light in cd/m^2.
//!
//! The mapping is Report ITU-R BT.2446-1's conversion method C (2021,
//! section 6.1.4): a [`Curve`] of the luminance alone, linear below an
//! inflection and logarithmic above it (equation 5), each pixel's
//! chromaticity kept ([`Curve::shown`]; equations 11 to 13 with the crosstalk's
//! alpha at nought, which section 6.1.2 allows). Its parameters follow from
//! three conditions (equations 7 to 9), and the Report derives them for its
//! own intent -- a 1000 cd/m^2 HLG picture onto a 100 cd/m^2 SDR display,
//! the published set of equation 10, which [`Curve::derived`] reproduces --
//! and says other intents derive others. The desktop's ([`Curve::for_display`])
//! are three:
//!
//! - the gain is that of the SDR rendering of the HDR picture: BT.2408-8's
//!   HDR reference white, [`SDR_WHITE`], at the panel's white, the inverse
//!   of the display-referred mapping BT.2408-8 section 5.1 gives of SDR
//!   into HDR. White paper in an HDR picture is white paper beside it on
//!   the desktop, and a grey card's, skin's and every mid tone's light is
//!   the SDR rendering's to the inflection;
//! - HDR reference white lands on [`REFERENCE_WHITE_SHOWN`] of the panel's
//!   white light: within 5 % of the white beside it, as the coordinator's
//!   ruling asks (2026-12-28). The Report asks of method C "approximately
//!   95 % SDR signal level" (section 6), a signal; in light that is 0.95 to
//!   the power 2.4 (BT.1886), 88 %, which leaves paper grey beside a white
//!   window, so the desktop holds 95 % of the light;
//! - the inflection is where the content's mastering peak lands on the
//!   panel's white: nothing is clipped, and only what lies above the
//!   inflection -- at 188 cd/m^2 for a 1000 cd/m^2 master, above every
//!   skin tone of BT.2408-8 Table 2 ([`SKIN_TOP`]) -- is rolled off.
//!
//! Decision 0430 compares it, by numbers over a ramp, with BT.2408-8 Annex
//! 5's EETF and BT.2446-1's method A, and says why it is the one.
//!
//! These functions are the reference: the programs that run the mapping on
//! the card -- the UI renderer's texture program, atomos Media's renderer
//! -- take a curve's five numbers from [`Curve::for_display`] and carry a
//! copy of [`Curve::shown`], held to these functions by a test of theirs;
//! nothing runs them on the processor at display.

/// PQ's `m1`: 2610 / 16384 (ST 2084; BT.2100-2 Table 4).
pub const PQ_M1: f64 = 2610.0 / 16384.0;
/// PQ's `m2`: 2523 / 4096 * 128.
pub const PQ_M2: f64 = 2523.0 / 4096.0 * 128.0;
/// PQ's `c1`: 3424 / 4096.
pub const PQ_C1: f64 = 3424.0 / 4096.0;
/// PQ's `c2`: 2413 / 4096 * 32.
pub const PQ_C2: f64 = 2413.0 / 4096.0 * 32.0;
/// PQ's `c3`: 2392 / 4096 * 32.
pub const PQ_C3: f64 = 2392.0 / 4096.0 * 32.0;
/// The luminance a PQ signal of one is, in cd/m^2.
pub const PQ_PEAK: f64 = 10_000.0;

/// HLG's `a` (BT.2100-2 Table 5).
pub const HLG_A: f64 = 0.178_832_77;
/// HLG's `b`: 1 - 4a.
pub const HLG_B: f64 = 1.0 - 4.0 * HLG_A;
/// HLG's `c`: 0.5 - a ln(4a), to BT.2100's eight places.
pub const HLG_C: f64 = 0.559_910_73;
/// The peak of BT.2100's reference display, on which an HLG signal is
/// shown before it is mapped, in cd/m^2: what its system gamma of 1.2 is
/// for (BT.2100-2 Table 5); and the mastering peak taken where a PQ
/// signal states none.
pub const HLG_REFERENCE_PEAK: f64 = 1000.0;
/// The luminance weights of BT.2020's primaries (BT.2100-2 Table 5;
/// BT.2446-1 equation 3, the middle row): HLG's OOTF and the curve take a
/// pixel's luminance by them.
pub const LUMINANCE: [f64; 3] = [0.2627, 0.6780, 0.0593];

/// HDR reference white, in cd/m^2 (Report ITU-R BT.2408-8 Table 1): diffuse
/// white, a sheet of paper, the light the panel's white stands for.
pub const SDR_WHITE: f64 = 203.0;

/// The share of the panel's white light HDR reference white is shown at:
/// the desktop's condition, within 5 % of the white (BT.2446-1 section 6
/// asks "approximately 95 % SDR signal level", 88 % of the light, of its
/// own intent).
pub const REFERENCE_WHITE_SHOWN: f64 = 0.95;

/// The brightest skin tone of BT.2408-8 Table 2 -- Fitzpatrick types 1 and
/// 2, 65 to 110 cd/m^2 --: the inflection lies at or above it, so that
/// every skin tone is shown as the SDR rendering shows it (BT.2446-1
/// section 6.1.4: "the inflection point should be higher than the skin
/// tone").
pub const SKIN_TOP: f64 = 110.0;

/// The luminance, in cd/m^2, of the PQ signal `signal` (ST 2084's EOTF);
/// a signal outside nought to one is taken at its nearer end.
#[must_use]
pub fn pq_eotf(signal: f64) -> f64 {
    let power = signal.clamp(0.0, 1.0).powf(1.0 / PQ_M2);
    let ratio = (power - PQ_C1).max(0.0) / (PQ_C2 - PQ_C3 * power);
    PQ_PEAK * ratio.powf(1.0 / PQ_M1)
}

/// The PQ signal of `luminance` cd/m^2 (ST 2084's inverse EOTF), a
/// luminance outside nought to [`PQ_PEAK`] taken at its nearer end.
#[must_use]
pub fn pq_inverse_eotf(luminance: f64) -> f64 {
    let power = (luminance.clamp(0.0, PQ_PEAK) / PQ_PEAK).powf(PQ_M1);
    ((PQ_C1 + PQ_C2 * power) / (1.0 + PQ_C3 * power)).powf(PQ_M2)
}

/// The scene light, nought to one, of the HLG signal `signal` (BT.2100-2
/// Table 5's inverse OETF); a signal outside nought to one is taken at its
/// nearer end.
#[must_use]
pub fn hlg_inverse_oetf(signal: f64) -> f64 {
    let signal = signal.clamp(0.0, 1.0);
    if signal <= 0.5 {
        signal * signal / 3.0
    } else {
        (((signal - HLG_C) / HLG_A).exp() + HLG_B) / 12.0
    }
}

/// The display light, in cd/m^2, of `scene` light (each channel nought to
/// one) shown on a display of peak `peak` with a black of nought: HLG's
/// OOTF, its system gamma 1.2 at 1000 cd/m^2 and 1.2 + 0.42 log10(peak /
/// 1000) at another (BT.2100-2 Table 5).
#[must_use]
pub fn hlg_ootf(scene: [f64; 3], peak: f64) -> [f64; 3] {
    let gamma = 1.2 + 0.42 * (peak / HLG_REFERENCE_PEAK).log10();
    let scale = peak * luminance(scene).max(0.0).powf(gamma - 1.0);
    scene.map(|channel| scale * channel)
}

/// The luminance of BT.2020 linear RGB `rgb`, by [`LUMINANCE`].
#[must_use]
pub fn luminance(rgb: [f64; 3]) -> f64 {
    rgb.iter()
        .zip(LUMINANCE)
        .map(|(channel, weight)| channel * weight)
        .sum()
}

/// A tone curve of BT.2446-1's method C (equation 5): `k1` times the
/// luminance below the inflection, `k2 ln(Y / inflection - k3) + k4` at
/// and above it, the result taken within nought and the display's white.
/// The luminance is in the HDR picture's unit, the result in the
/// display's: cd/m^2 and cd/m^2 in the Report, cd/m^2 and shares of the
/// panel's white on the desktop.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Curve {
    /// The gain of the linear part.
    pub k1: f64,
    /// The scale of the logarithmic part.
    pub k2: f64,
    /// The offset inside its logarithm.
    pub k3: f64,
    /// The offset of its result.
    pub k4: f64,
    /// The luminance the logarithmic part starts at; infinite where the
    /// curve is linear throughout.
    pub inflection: f64,
    /// The display's white, which no result passes.
    pub white: f64,
}

impl Curve {
    /// The curve of gain `k1` whose logarithmic part starts at
    /// `inflection`, value and slope continuous there (equations 7 and
    /// 8), and takes the luminance `reference` -- HDR reference white -- to
    /// `shown` (equation 9), on a display of white `white`. Equation 9 is
    /// solved for `u = 1 - k3`: `k1 inflection u ln(1 + (r - 1) / u)`, `r`
    /// the reference over the inflection, rises with `u` from nought
    /// toward `k1 inflection (r - 1)`, so the one `u` is found by halving.
    /// None where none is: unless `k1 inflection < shown < k1 reference`,
    /// the reference above the inflection, every value finite and the gain
    /// positive.
    #[must_use]
    pub fn derived(
        k1: f64,
        inflection: f64,
        reference: f64,
        shown: f64,
        white: f64,
    ) -> Option<Self> {
        let knee = k1 * inflection;
        let ratio = reference / inflection;
        let wanted = (shown - knee) / knee;
        let sound = [k1, inflection, reference, shown, white]
            .iter()
            .all(|value| value.is_finite() && *value > 0.0);
        if !sound || reference <= inflection || shown <= knee || shown >= k1 * reference {
            return None;
        }
        let gained = |u: f64| u * ((ratio - 1.0) / u).ln_1p();
        // Halved between two bounds a factor apart, by their geometric
        // middle: `gained` reaches `wanted` at a `u` of any size, but
        // where `wanted` is `r - 1` within the floats' rounding, which no
        // bound reaches: the curve met is checked at the end.
        let (mut low, mut high) = (f64::MIN_POSITIVE, 1.0);
        for _ in 0..EXPANSIONS {
            if gained(high) >= wanted {
                break;
            }
            low = high;
            high *= 1e3;
        }
        for _ in 0..HALVINGS {
            let middle = (low * high).sqrt();
            if gained(middle) < wanted {
                low = middle;
            } else {
                high = middle;
            }
        }
        let u = (low * high).sqrt();
        let met = (gained(u) - wanted).abs() <= 1e-9 * wanted;
        let k2 = knee * u;
        met.then(|| Self {
            k1,
            k2,
            k3: 1.0 - u,
            k4: knee - k2 * u.ln(),
            inflection,
            white,
        })
    }

    /// The desktop's curve for content mastered to a peak of `peak` cd/m^2
    /// -- its mastering display's, or [`HLG_REFERENCE_PEAK`] where it
    /// states none, as also where it states none that is a luminance --,
    /// onto a panel whose white is one: its gain one over [`SDR_WHITE`],
    /// HDR reference white shown at [`REFERENCE_WHITE_SHOWN`], and the
    /// inflection, at or above [`SKIN_TOP`], where the peak lands on the
    /// panel's white (the module's text). A peak too near reference white
    /// for that -- below 215.9 cd/m^2, where even the inflection at the
    /// skin's top leaves the peak short of white -- is shown by the gain
    /// alone, the little above reference white taken at the panel's white.
    #[must_use]
    pub fn for_display(peak: f64) -> Self {
        let peak = if peak.is_finite() && peak > 0.0 {
            peak
        } else {
            HLG_REFERENCE_PEAK
        };
        let k1 = 1.0 / SDR_WHITE;
        let through =
            |inflection: f64| Self::derived(k1, inflection, SDR_WHITE, REFERENCE_WHITE_SHOWN, 1.0);
        let linear = Self {
            k1,
            k2: 0.0,
            k3: 0.0,
            k4: 0.0,
            inflection: f64::INFINITY,
            white: 1.0,
        };
        // The peak, unclamped, falls as the inflection rises: from the
        // skin's top to where the knee reaches the reference's share.
        let unclamped = |curve: &Self| curve.logarithmic(peak);
        let (mut low, mut high) = (SKIN_TOP, REFERENCE_WHITE_SHOWN / k1);
        match through(low) {
            Some(curve) if unclamped(&curve) >= 1.0 => {}
            _ => return linear,
        }
        for _ in 0..HALVINGS {
            let middle = f64::midpoint(low, high);
            match through(middle) {
                Some(curve) if unclamped(&curve) >= 1.0 => low = middle,
                _ => high = middle,
            }
        }
        through(low).unwrap_or(linear)
    }

    /// Its logarithmic part at `luminance`, unclamped.
    fn logarithmic(&self, luminance: f64) -> f64 {
        self.k2 * (luminance / self.inflection - self.k3).ln() + self.k4
    }

    /// The display's light for the luminance `luminance`: equation 5,
    /// taken within nought and the display's white.
    #[must_use]
    pub fn map(&self, luminance: f64) -> f64 {
        let mapped = if luminance < self.inflection {
            self.k1 * luminance
        } else {
            self.logarithmic(luminance)
        };
        mapped.clamp(0.0, self.white)
    }

    /// The display's light of BT.2020 linear display light `rgb`: its
    /// luminance mapped ([`Curve::map`]), its chromaticity kept -- each
    /// channel scaled by the luminance's ratio (BT.2446-1 equations 11 to
    /// 13 with alpha at nought). Black, of no luminance, stays black.
    #[must_use]
    pub fn shown(&self, rgb: [f64; 3]) -> [f64; 3] {
        let light = luminance(rgb);
        if light <= 0.0 || !light.is_finite() {
            return [0.0; 3];
        }
        let ratio = self.map(light) / light;
        rgb.map(|channel| channel * ratio)
    }
}

/// How often a bound is halved: past f64's precision for any bounds.
const HALVINGS: usize = 200;

/// How often the upper bound of `u` grows a thousandfold, at most: to
/// 1e300, short of f64's largest.
const EXPANSIONS: usize = 100;
