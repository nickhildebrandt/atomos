// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `j2c::codestream` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); every list held of the budget, the step sizes and
// precinct sizes kept in arrays of the most the standard allows, the exact
// choice of the reduced resolution, the reading without a strict mode,
// the 65,535 layers of T.800 Table A.14 read where upstream refused more
// than 32, a precision of 32 to 38 bits refused as unsupported, the PLM
// marker read past, and data that end inside a marker segment refused as
// cut are atomos's own.

//! The main header of a codestream (T.800 A.4 to A.9): the image and tile
//! sizes of SIZ, the coding styles of COD and COC, the quantisation of QCD
//! and QCC, the region shifts of RGN, the progression changes of POC and
//! the packet headers of PPM.

use std::ops::Range;

use atomos_budget::{Budget, HeldVec};

use super::structure::SubBandType;
use crate::reader::CodestreamReader;
use crate::{Error, Settings};

/// The most tiles a codestream addresses: Isot, a tile's index, runs from
/// 0 to 65,534 (T.800 A.4.2). A grid of more is refused when the SIZ
/// marker is read, before any tile is counted out (atomos's own: upstream
/// walks every tile of the grid).
const MAX_TILES: u32 = 65_535;

/// The most decomposition levels a coding style may state (T.800 Table
/// A.15).
pub(crate) const MAX_DECOMPOSITION_LEVELS: u8 = 32;

/// The most reduction an image is decoded at: the largest whose factor,
/// 2 to the reduction, a `u32` holds. A coding style may state 32 levels,
/// and a target of no pixels fits every reduction, so the factor would
/// overflow without this bound.
const MAX_REDUCTION: u8 = 31;

/// The most resolution levels: one more than the decomposition levels.
const MAX_RESOLUTIONS: usize = MAX_DECOMPOSITION_LEVELS as usize + 1;

/// The most step sizes a component's quantisation is read for: the LL
/// band's and three for each decomposition level (T.800 A.6.4).
const MAX_STEP_SIZES: usize = 1 + 3 * MAX_DECOMPOSITION_LEVELS as usize;

/// The largest precinct exponent (T.800 Table A.21: four bits).
const MAX_PRECINCT_EXPONENT: u8 = 15;

/// The most bits a sample may have here: a coefficient is held in 32 bits,
/// one of them its sign, as `OpenJPEG` holds it (T.800 Table A.11 allows 38;
/// more is [`Error::UnsupportedPrecision`]).
pub(crate) const MAX_PRECISION: u8 = 31;

/// The most bits T.800 Table A.11 lets a sample have; more is a SIZ
/// marker segment that says what cannot be.
const MAX_STATED_PRECISION: u8 = 38;

/// The markers of T.800 Table A.2.
pub(crate) mod markers {
    /// Start of codestream.
    pub(crate) const SOC: u8 = 0x4F;
    /// Start of tile-part.
    pub(crate) const SOT: u8 = 0x90;
    /// Start of data.
    pub(crate) const SOD: u8 = 0x93;
    /// End of codestream.
    pub(crate) const EOC: u8 = 0xD9;
    /// Image and tile size.
    pub(crate) const SIZ: u8 = 0x51;
    /// Coding style default.
    pub(crate) const COD: u8 = 0x52;
    /// Coding style component.
    pub(crate) const COC: u8 = 0x53;
    /// Region of interest.
    pub(crate) const RGN: u8 = 0x5E;
    /// Quantisation default.
    pub(crate) const QCD: u8 = 0x5C;
    /// Quantisation component.
    pub(crate) const QCC: u8 = 0x5D;
    /// Progression order change.
    pub(crate) const POC: u8 = 0x5F;
    /// Tile-part lengths.
    pub(crate) const TLM: u8 = 0x55;
    /// Packet length, tile-part header.
    pub(crate) const PLT: u8 = 0x58;
    /// Packet length, main header.
    pub(crate) const PLM: u8 = 0x57;
    /// Packed packet headers, main header.
    pub(crate) const PPM: u8 = 0x60;
    /// Packed packet headers, tile-part header.
    pub(crate) const PPT: u8 = 0x61;
    /// Start of packet.
    pub(crate) const SOP: u8 = 0x91;
    /// End of packet header.
    pub(crate) const EPH: u8 = 0x92;
    /// Component registration.
    pub(crate) const CRG: u8 = 0x63;
    /// Comment.
    pub(crate) const COM: u8 = 0x64;
}

/// The main header, read.
#[derive(Debug)]
pub(crate) struct Header {
    pub(crate) size: SizeData,
    pub(crate) coding_style: CodingStyleDefault,
    pub(crate) components: HeldVec<ComponentInfo>,
    /// The bytes of every PPM marker segment, in the order of their Zppm.
    pub(crate) ppm_data: HeldVec<u8>,
    /// The packet headers of each tile-part, in order: ranges of
    /// `ppm_data` (T.800 A.7.4).
    pub(crate) ppm_packets: HeldVec<Range<usize>>,
    pub(crate) progression_changes: HeldVec<ProgressionChange>,
    /// The decomposition levels not decoded: the resolution is reduced by
    /// 2 to this power.
    pub(crate) reduction: u8,
}

/// Where the data end inside the segment of `marker`, one a header may
/// hold: none for a marker with no segment (T.800 A.1.4), one this decoder
/// does not know, and SIZ and SOT, which their own reads check.
pub(crate) fn segment(marker: u8) -> Option<&'static str> {
    Some(match marker {
        markers::COD => "inside a COD marker segment",
        markers::COC => "inside a COC marker segment",
        markers::QCD => "inside a QCD marker segment",
        markers::QCC => "inside a QCC marker segment",
        markers::RGN => "inside an RGN marker segment",
        markers::POC => "inside a POC marker segment",
        markers::TLM => "inside a TLM marker segment",
        markers::PLT => "inside a PLT marker segment",
        markers::PLM => "inside a PLM marker segment",
        markers::PPM => "inside a PPM marker segment",
        markers::PPT => "inside a PPT marker segment",
        markers::CRG => "inside the CRG marker segment",
        markers::COM => "inside a COM marker segment",
        _ => return None,
    })
}

/// Reads the main header after SOC, up to the first SOT.
pub(crate) fn read_header(
    reader: &mut CodestreamReader<'_>,
    settings: &Settings,
    budget: &Budget,
) -> Result<Header, Error> {
    if reader.read_marker()? != markers::SIZ {
        return Err(Error::MarkerExpected("SIZ"));
    }
    let mut size = size_marker(reader, budget)?;
    size.tile_count()?;

    let component_count = size.components.len();
    // SIZ counts its components in a u16 (T.800 A.5.1).
    let csiz = u16::try_from(component_count).unwrap_or(u16::MAX);
    let mut cod = None;
    let mut qcd = None;
    let mut coc_components: HeldVec<Option<CodingStyleComponent>> =
        HeldVec::filled(budget, component_count, None)?;
    let mut qcc_components: HeldVec<Option<QuantisationInfo>> =
        HeldVec::filled(budget, component_count, None)?;
    let mut roi_shifts: HeldVec<u8> = HeldVec::filled(budget, component_count, 0)?;
    let mut ppm_markers: HeldVec<(u8, &[u8])> = HeldVec::new(budget);
    let mut progression_changes = HeldVec::new(budget);

    loop {
        budget.spend(1)?;
        if reader.at_end() {
            return Err(Error::Truncated("inside the main header"));
        }
        let marker = reader.next_marker()?;
        if marker == markers::SOT {
            break;
        }
        reader.read_marker()?;
        if let Some(segment) = segment(marker) {
            reader.segment_fits(segment)?;
        }
        match marker {
            markers::COD => cod = Some(cod_marker(reader).ok_or(Error::BrokenMarker("COD"))?),
            markers::COC => {
                let (index, coc) = coc_marker(reader, csiz).ok_or(Error::BrokenMarker("COC"))?;
                place(&mut coc_components, index, Some(coc), "COC")?;
            }
            markers::QCD => qcd = Some(qcd_marker(reader).ok_or(Error::BrokenMarker("QCD"))?),
            markers::QCC => {
                let (index, qcc) = qcc_marker(reader, csiz).ok_or(Error::BrokenMarker("QCC"))?;
                place(&mut qcc_components, index, Some(qcc), "QCC")?;
            }
            markers::RGN => {
                let (index, shift) = rgn_marker(reader, csiz).ok_or(Error::BrokenMarker("RGN"))?;
                place(&mut roi_shifts, index, shift, "RGN")?;
            }
            markers::TLM => skip_marker_segment(reader).ok_or(Error::BrokenMarker("TLM"))?,
            markers::PLM => skip_marker_segment(reader).ok_or(Error::BrokenMarker("PLM"))?,
            markers::COM => skip_marker_segment(reader).ok_or(Error::BrokenMarker("COM"))?,
            markers::CRG => skip_marker_segment(reader).ok_or(Error::BrokenMarker("CRG"))?,
            markers::PPM => {
                let marker = ppm_marker(reader).ok_or(Error::BrokenMarker("PPM"))?;
                ppm_markers.push(marker)?;
            }
            markers::POC => poc_marker(reader, csiz, &mut progression_changes)?,
            // The reserved markers of T.800 A.1.4 carry no segment.
            0x30..=0x3F => {}
            _ => return Err(Error::UnknownMarker),
        }
    }

    let cod = cod.ok_or(Error::MarkerMissing("COD"))?;
    let qcd = qcd.ok_or(Error::MarkerMissing("QCD"))?;

    let mut components = HeldVec::new(budget);
    components.make_room(component_count)?;
    for (((component_size, coc), qcc), roi_shift) in size
        .components
        .iter()
        .zip(coc_components.iter())
        .zip(qcc_components.iter())
        .zip(roi_shifts.iter())
    {
        let coding_style = coc.map_or(cod.component, |mut coc| {
            coc.flags.raw |= cod.component.flags.raw;
            coc
        });
        components.push(ComponentInfo {
            size: *component_size,
            coding_style,
            quantisation: qcc.unwrap_or(qcd),
            roi_shift: *roi_shift,
        })?;
    }
    validate(&components)?;

    let reduction = settings
        .target_size
        .map_or(0, |target| size.reduction_for(target, &components));
    size.x_resolution_shrink_factor = 1 << reduction;
    size.y_resolution_shrink_factor = 1 << reduction;

    let (ppm_data, ppm_packets) = ppm_packets(&mut ppm_markers, budget)?;

    Ok(Header {
        size,
        coding_style: cod,
        components,
        ppm_data,
        ppm_packets,
        progression_changes,
        reduction,
    })
}

/// A component's parameters: its size and precision from SIZ, its coding
/// style, quantisation and region shift.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ComponentInfo {
    pub(crate) size: ComponentSize,
    pub(crate) coding_style: CodingStyleComponent,
    pub(crate) quantisation: QuantisationInfo,
    pub(crate) roi_shift: u8,
}

impl ComponentInfo {
    /// The exponent and mantissa of a sub-band's quantisation step size
    /// at `resolution` (T.800 E.1.1; derived quantisation, equation E-5).
    pub(crate) fn exponent_mantissa(
        &self,
        sub_band_type: SubBandType,
        resolution: u8,
    ) -> Result<(u16, u16), Error> {
        let levels = u16::from(self.coding_style.parameters.decomposition_levels);
        let band = match sub_band_type {
            SubBandType::LowLow | SubBandType::HighLow => 0,
            SubBandType::LowHigh => 1,
            SubBandType::HighHigh => 2,
        };
        let step_sizes = self.quantisation.step_sizes();
        match self.quantisation.style {
            QuantisationStyle::None | QuantisationStyle::ScalarExpounded => {
                let index = match resolution.checked_sub(1) {
                    None => 0,
                    Some(level) => 1 + usize::from(level) * 3 + band,
                };
                step_sizes
                    .get(index)
                    .map(|step| (step.exponent, step.mantissa))
                    .ok_or(Error::NoStepSizes)
            }
            QuantisationStyle::ScalarDerived => {
                let first = step_sizes.first().ok_or(Error::NoStepSizes)?;
                let level = if resolution == 0 {
                    levels
                } else {
                    levels + 1 - u16::from(resolution)
                };
                let exponent = first
                    .exponent
                    .checked_sub(levels)
                    .and_then(|exponent| exponent.checked_add(level))
                    .ok_or(Error::ExponentInvalid)?;
                Ok((exponent, first.mantissa))
            }
        }
    }

    /// The wavelet of the component's coding style.
    pub(crate) fn wavelet(&self) -> Wavelet {
        self.coding_style.parameters.wavelet
    }

    /// The resolution levels: one more than the decomposition levels.
    pub(crate) fn resolution_levels(&self) -> u8 {
        self.coding_style.parameters.decomposition_levels + 1
    }

    /// The decomposition levels.
    pub(crate) fn decomposition_levels(&self) -> u8 {
        self.coding_style.parameters.decomposition_levels
    }

    /// The code-block style.
    pub(crate) fn code_block_style(&self) -> CodeBlockStyle {
        self.coding_style.parameters.code_block_style
    }
}

/// The progression orders of T.800 Table A.16.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProgressionOrder {
    LayerResolutionComponentPosition,
    ResolutionLayerComponentPosition,
    ResolutionPositionComponentLayer,
    PositionComponentResolutionLayer,
    ComponentPositionResolutionLayer,
}

impl ProgressionOrder {
    fn from_byte(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::LayerResolutionComponentPosition),
            1 => Some(Self::ResolutionLayerComponentPosition),
            2 => Some(Self::ResolutionPositionComponentLayer),
            3 => Some(Self::PositionComponentResolutionLayer),
            4 => Some(Self::ComponentPositionResolutionLayer),
            _ => None,
        }
    }
}

/// One progression of a POC marker (T.800 A.6.6).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ProgressionChange {
    pub(crate) resolution_start: u8,
    pub(crate) component_start: u16,
    pub(crate) layer_end: u16,
    pub(crate) resolution_end: u8,
    pub(crate) component_end: u16,
    pub(crate) order: ProgressionOrder,
}

/// The wavelets of T.800 Table A.20.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wavelet {
    Irreversible97,
    Reversible53,
}

impl Wavelet {
    fn from_byte(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Irreversible97),
            1 => Some(Self::Reversible53),
            _ => None,
        }
    }
}

/// The flags of Scod and Scoc (T.800 Tables A.13 and A.23).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CodingStyleFlags {
    pub(crate) raw: u8,
}

impl CodingStyleFlags {
    /// Whether SOP markers may precede the packets.
    pub(crate) fn may_use_sop_markers(self) -> bool {
        self.raw & 0x02 != 0
    }

    /// Whether an EPH marker ends each packet header.
    pub(crate) fn uses_eph_marker(self) -> bool {
        self.raw & 0x04 != 0
    }

    fn has_precincts(self) -> bool {
        self.raw & 0x01 != 0
    }
}

/// The code-block style of T.800 Table A.19.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the five independent flags of T.800 Table A.19"
)]
pub(crate) struct CodeBlockStyle {
    pub(crate) selective_arithmetic_coding_bypass: bool,
    pub(crate) reset_context_probabilities: bool,
    pub(crate) termination_on_each_pass: bool,
    pub(crate) vertically_causal_context: bool,
    pub(crate) segmentation_symbols: bool,
}

impl CodeBlockStyle {
    fn from_byte(value: u8) -> Self {
        Self {
            selective_arithmetic_coding_bypass: value & 0x01 != 0,
            reset_context_probabilities: value & 0x02 != 0,
            termination_on_each_pass: value & 0x04 != 0,
            vertically_causal_context: value & 0x08 != 0,
            segmentation_symbols: value & 0x20 != 0,
        }
    }
}

/// The quantisation styles of T.800 Table A.28.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuantisationStyle {
    None,
    ScalarDerived,
    ScalarExpounded,
}

impl QuantisationStyle {
    fn from_byte(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::None),
            1 => Some(Self::ScalarDerived),
            2 => Some(Self::ScalarExpounded),
            _ => None,
        }
    }
}

/// A step size's exponent and mantissa (T.800 Tables A.29 and A.30).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct StepSize {
    pub(crate) mantissa: u16,
    pub(crate) exponent: u16,
}

/// A component's quantisation: the first step sizes of its marker, as
/// many as the most decomposition levels use.
#[derive(Debug, Clone, Copy)]
pub(crate) struct QuantisationInfo {
    pub(crate) style: QuantisationStyle,
    pub(crate) guard_bits: u8,
    step_sizes: [StepSize; MAX_STEP_SIZES],
    step_size_count: u8,
}

impl QuantisationInfo {
    /// The step sizes read.
    pub(crate) fn step_sizes(&self) -> &[StepSize] {
        self.step_sizes
            .get(..usize::from(self.step_size_count))
            .unwrap_or_default()
    }
}

/// The coding style default of COD (T.800 A.6.1).
#[derive(Debug, Clone, Copy)]
pub(crate) struct CodingStyleDefault {
    pub(crate) progression_order: ProgressionOrder,
    /// The quality layers, 1 to 65,535 (T.800 Table A.14).
    pub(crate) layers: u16,
    pub(crate) component_transform: bool,
    pub(crate) component: CodingStyleComponent,
}

/// A component's coding style of COD or COC.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CodingStyleComponent {
    pub(crate) flags: CodingStyleFlags,
    pub(crate) parameters: CodingStyleParameters,
}

/// The parameters of `SPcod` and `SPcoc` (T.800 Table A.15).
#[derive(Debug, Clone, Copy)]
pub(crate) struct CodingStyleParameters {
    pub(crate) decomposition_levels: u8,
    /// The code-block width's exponent, from 2 to 10.
    pub(crate) code_block_width: u8,
    /// The code-block height's exponent, from 2 to 10.
    pub(crate) code_block_height: u8,
    pub(crate) code_block_style: CodeBlockStyle,
    pub(crate) wavelet: Wavelet,
    /// Each resolution's precinct width and height exponents.
    pub(crate) precinct_exponents: [(u8, u8); MAX_RESOLUTIONS],
}

/// The image and tile sizes of SIZ (T.800 A.5.1).
#[derive(Debug)]
pub(crate) struct SizeData {
    pub(crate) reference_grid_width: u32,
    pub(crate) reference_grid_height: u32,
    pub(crate) image_area_x_offset: u32,
    pub(crate) image_area_y_offset: u32,
    pub(crate) tile_width: u32,
    pub(crate) tile_height: u32,
    pub(crate) tile_x_offset: u32,
    pub(crate) tile_y_offset: u32,
    pub(crate) components: HeldVec<ComponentSize>,
    /// The subsampling every component shares, which the image is decoded
    /// at; 1 where the components differ.
    pub(crate) x_shrink_factor: u32,
    pub(crate) y_shrink_factor: u32,
    /// 2 to the power of the reduction.
    pub(crate) x_resolution_shrink_factor: u32,
    pub(crate) y_resolution_shrink_factor: u32,
}

impl SizeData {
    /// The tile's column.
    pub(crate) fn tile_x(&self, index: u32) -> u32 {
        index % self.x_tile_count()
    }

    /// The tile's row.
    pub(crate) fn tile_y(&self, index: u32) -> u32 {
        index / self.x_tile_count()
    }

    /// The tiles across (T.800 equation B-5).
    pub(crate) fn x_tile_count(&self) -> u32 {
        (self.reference_grid_width - self.tile_x_offset).div_ceil(self.tile_width)
    }

    /// The tiles down.
    pub(crate) fn y_tile_count(&self) -> u32 {
        (self.reference_grid_height - self.tile_y_offset).div_ceil(self.tile_height)
    }

    /// The tiles of the image: at most [`MAX_TILES`], the tiles a
    /// tile-part can name.
    ///
    /// # Errors
    ///
    /// [`Error::TooManyTiles`] for a grid of more.
    pub(crate) fn tile_count(&self) -> Result<u32, Error> {
        self.x_tile_count()
            .checked_mul(self.y_tile_count())
            .filter(|count| *count <= MAX_TILES)
            .ok_or(Error::TooManyTiles)
    }

    /// The image's left edge at the decoded resolution.
    pub(crate) fn image_x_offset(&self) -> u32 {
        scaled(self.image_area_x_offset, self.x_divisor())
    }

    /// The image's top edge at the decoded resolution.
    pub(crate) fn image_y_offset(&self) -> u32 {
        scaled(self.image_area_y_offset, self.y_divisor())
    }

    /// The image's width at the decoded resolution.
    pub(crate) fn image_width(&self) -> u32 {
        extent(
            self.reference_grid_width,
            self.image_area_x_offset,
            self.x_divisor(),
        )
    }

    /// The image's height at the decoded resolution.
    pub(crate) fn image_height(&self) -> u32 {
        extent(
            self.reference_grid_height,
            self.image_area_y_offset,
            self.y_divisor(),
        )
    }

    /// The image's width at the full resolution.
    pub(crate) fn full_width(&self) -> u32 {
        extent(
            self.reference_grid_width,
            self.image_area_x_offset,
            u64::from(self.x_shrink_factor),
        )
    }

    /// The image's height at the full resolution.
    pub(crate) fn full_height(&self) -> u32 {
        extent(
            self.reference_grid_height,
            self.image_area_y_offset,
            u64::from(self.y_shrink_factor),
        )
    }

    /// How much finer the image's grid is than the component's.
    pub(crate) fn output_scale(&self, component: ComponentSize) -> (u32, u32) {
        (
            u32::from(component.horizontal_resolution) / self.x_shrink_factor,
            u32::from(component.vertical_resolution) / self.y_shrink_factor,
        )
    }

    /// The reduction to decode at for `target`: the most decomposition
    /// levels, at most every component's, whose discarding leaves the
    /// image at least `target` wide and high (T.800 B.5: a resolution's
    /// size is the full one divided by 2 to the reduction, rounded up at
    /// each edge); none where even the full image is smaller; never more
    /// than [`MAX_REDUCTION`].
    fn reduction_for(&self, target: (u32, u32), components: &[ComponentInfo]) -> u8 {
        let most = components
            .iter()
            .map(ComponentInfo::decomposition_levels)
            .min()
            .unwrap_or(0)
            .min(MAX_REDUCTION);
        let fits = |reduction: u8| {
            let divisor = 1_u64 << reduction;
            extent(
                self.reference_grid_width,
                self.image_area_x_offset,
                u64::from(self.x_shrink_factor) * divisor,
            ) >= target.0
                && extent(
                    self.reference_grid_height,
                    self.image_area_y_offset,
                    u64::from(self.y_shrink_factor) * divisor,
                ) >= target.1
        };
        (1..=most)
            .take_while(|reduction| fits(*reduction))
            .last()
            .unwrap_or(0)
    }

    fn x_divisor(&self) -> u64 {
        u64::from(self.x_shrink_factor) * u64::from(self.x_resolution_shrink_factor)
    }

    fn y_divisor(&self) -> u64 {
        u64::from(self.y_shrink_factor) * u64::from(self.y_resolution_shrink_factor)
    }
}

/// `value` divided by `divisor`, rounded up; never more than `value`.
pub(crate) fn scaled(value: u32, divisor: u64) -> u32 {
    u32::try_from(u64::from(value).div_ceil(divisor.max(1))).unwrap_or(value)
}

/// The size from `start` to `end` on a grid `divisor` times coarser.
fn extent(end: u32, start: u32, divisor: u64) -> u32 {
    scaled(end, divisor).saturating_sub(scaled(start, divisor))
}

/// A component's precision, sign and subsampling of SIZ.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ComponentSize {
    pub(crate) precision: u8,
    pub(crate) is_signed: bool,
    pub(crate) horizontal_resolution: u8,
    pub(crate) vertical_resolution: u8,
}

/// Reads a COD marker segment (T.800 A.6.1).
pub(crate) fn cod_marker(reader: &mut CodestreamReader<'_>) -> Option<CodingStyleDefault> {
    reader.read_u16()?;
    let flags = CodingStyleFlags {
        raw: reader.read_byte()?,
    };
    let progression_order = ProgressionOrder::from_byte(reader.read_byte()?)?;
    let layers = reader.read_u16().filter(|layers| *layers > 0)?;
    let component_transform = reader.read_byte()? == 1;
    let parameters = coding_style_parameters(reader, flags)?;
    Some(CodingStyleDefault {
        progression_order,
        layers,
        component_transform,
        component: CodingStyleComponent { flags, parameters },
    })
}

/// A component index of COC, QCC, RGN or POC: a byte where the image has
/// fewer than 257 components, two bytes otherwise.
fn component_index(reader: &mut CodestreamReader<'_>, csiz: u16) -> Option<u16> {
    if csiz < 257 {
        reader.read_byte().map(u16::from)
    } else {
        reader.read_u16()
    }
}

/// Reads a COC marker segment (T.800 A.6.2).
pub(crate) fn coc_marker(
    reader: &mut CodestreamReader<'_>,
    csiz: u16,
) -> Option<(u16, CodingStyleComponent)> {
    reader.read_u16()?;
    let index = component_index(reader, csiz)?;
    let flags = CodingStyleFlags {
        raw: reader.read_byte()?,
    };
    let parameters = coding_style_parameters(reader, flags)?;
    Some((index, CodingStyleComponent { flags, parameters }))
}

/// Reads a QCD marker segment (T.800 A.6.4).
pub(crate) fn qcd_marker(reader: &mut CodestreamReader<'_>) -> Option<QuantisationInfo> {
    let length = reader.read_u16()?;
    let sqcd = reader.read_byte()?;
    let remaining = usize::from(length.checked_sub(3)?);
    quantisation_parameters(reader, sqcd, remaining)
}

/// Reads a QCC marker segment (T.800 A.6.5).
pub(crate) fn qcc_marker(
    reader: &mut CodestreamReader<'_>,
    csiz: u16,
) -> Option<(u16, QuantisationInfo)> {
    let length = reader.read_u16()?;
    let index = component_index(reader, csiz)?;
    let sqcc = reader.read_byte()?;
    let index_size = if csiz < 257 { 1 } else { 2 };
    let remaining = usize::from(length.checked_sub(3 + index_size)?);
    Some((index, quantisation_parameters(reader, sqcc, remaining)?))
}

/// Reads an RGN marker segment (T.800 A.6.3): the component and its
/// shift, which only the implicit style 0 has.
pub(crate) fn rgn_marker(reader: &mut CodestreamReader<'_>, csiz: u16) -> Option<(u16, u8)> {
    reader.read_u16()?;
    let index = component_index(reader, csiz)?;
    let style = reader.read_byte()?;
    let shift = reader.read_byte()?;
    Some((index, if style == 0 { shift } else { 0 }))
}

/// Reads a POC marker segment (T.800 A.6.6) into `changes`.
pub(crate) fn poc_marker(
    reader: &mut CodestreamReader<'_>,
    csiz: u16,
    changes: &mut HeldVec<ProgressionChange>,
) -> Result<(), Error> {
    let broken = Error::BrokenMarker("POC");
    let length = reader
        .read_u16()
        .and_then(|length| length.checked_sub(2))
        .ok_or(broken)?;
    let mut reader = CodestreamReader::new(reader.read_bytes(usize::from(length)).ok_or(broken)?);
    let entry_size = if csiz < 257 { 7 } else { 9 };
    for _ in 0..usize::from(length) / entry_size {
        let change = (|| {
            Some(ProgressionChange {
                resolution_start: reader.read_byte()?,
                component_start: component_index(&mut reader, csiz)?,
                layer_end: reader.read_u16()?,
                resolution_end: reader.read_byte()?,
                // A CEpoc of 0 is 256 (T.800 Table A.32).
                component_end: match component_index(&mut reader, csiz)? {
                    0 => 256,
                    index => index,
                },
                order: ProgressionOrder::from_byte(reader.read_byte()?)?,
            })
        })()
        .ok_or(broken)?;
        changes.push(change)?;
    }
    Ok(())
}

/// Sets the slot of the component a COC, QCC or RGN marker segment names.
fn place<T>(slots: &mut [T], index: u16, value: T, marker: &'static str) -> Result<(), Error> {
    *slots
        .get_mut(usize::from(index))
        .ok_or(Error::BrokenMarker(marker))? = value;
    Ok(())
}

/// Moves `reader` past a marker segment whose marker it has read, by the
/// segment's own length: the tile-part reader steps over the segments it
/// does not interpret. Nothing where the length is shorter than its own
/// two bytes or the data end first.
pub(crate) fn skip_marker_segment(reader: &mut CodestreamReader<'_>) -> Option<()> {
    let length = reader.read_u16()?.checked_sub(2)?;
    reader.skip_bytes(usize::from(length))
}

/// Holds every component's quantisation to the step sizes its levels need
/// (T.800 A.6.4: one for the LL band and three for each level).
fn validate(components: &[ComponentInfo]) -> Result<(), Error> {
    for component in components {
        let highest = usize::from(component.coding_style.parameters.decomposition_levels);
        let count = component.quantisation.step_sizes().len();
        if count == 0 {
            return Err(Error::NoStepSizes);
        }
        let expounded = matches!(
            component.quantisation.style,
            QuantisationStyle::None | QuantisationStyle::ScalarExpounded
        );
        if expounded && highest > 0 && 1 + (highest - 1) * 3 + 2 >= count {
            return Err(Error::TooFewStepSizes);
        }
    }
    Ok(())
}

/// Reads the SIZ marker segment (T.800 A.5.1) and checks its sizes.
fn size_marker(reader: &mut CodestreamReader<'_>, budget: &Budget) -> Result<SizeData, Error> {
    reader.segment_fits("inside the SIZ marker segment")?;
    let size = size_marker_inner(reader, budget)?.ok_or(Error::BrokenMarker("SIZ"))?;
    if size.tile_width == 0
        || size.tile_height == 0
        || size.tile_x_offset >= size.reference_grid_width
        || size.tile_y_offset >= size.reference_grid_height
    {
        return Err(Error::DimensionsInvalid);
    }
    // T.800 B.3: the first tile covers the image's top left sample.
    let first_tile_end_x = size.tile_x_offset.checked_add(size.tile_width);
    let first_tile_end_y = size.tile_y_offset.checked_add(size.tile_height);
    if size.tile_x_offset > size.image_area_x_offset
        || size.tile_y_offset > size.image_area_y_offset
        || first_tile_end_x.is_none_or(|end| end <= size.image_area_x_offset)
        || first_tile_end_y.is_none_or(|end| end <= size.image_area_y_offset)
    {
        return Err(Error::TileOffsetsInvalid);
    }
    if size
        .components
        .iter()
        .any(|component| component.vertical_resolution == 0 || component.horizontal_resolution == 0)
    {
        return Err(Error::ComponentInvalid);
    }
    Ok(size)
}

#[expect(
    clippy::similar_names,
    reason = "the fields of SIZ as T.800 Table A.9 names them"
)]
fn size_marker_inner(
    reader: &mut CodestreamReader<'_>,
    budget: &Budget,
) -> Result<Option<SizeData>, Error> {
    let fields = (|| {
        reader.read_u16()?;
        reader.read_u16()?;
        let mut field = || reader.read_u32();
        Some([
            field()?,
            field()?,
            field()?,
            field()?,
            field()?,
            field()?,
            field()?,
            field()?,
        ])
    })();
    let Some([xsiz, ysiz, xosiz, yosiz, xtsiz, ytsiz, xtosiz, ytosiz]) = fields else {
        return Ok(None);
    };
    let Some(csiz) = reader.read_u16() else {
        return Ok(None);
    };
    if xosiz >= xsiz || yosiz >= ysiz || csiz == 0 {
        return Ok(None);
    }
    // Each component takes three bytes, so the list is no longer than
    // the marker segment is.
    let Some(bytes) = reader.read_bytes(usize::from(csiz) * 3) else {
        return Ok(None);
    };
    let mut components = HeldVec::new(budget);
    components.make_room(usize::from(csiz))?;
    let mut unsupported = false;
    for &[ssiz, xrsiz, yrsiz] in bytes.as_chunks::<3>().0 {
        let precision = (ssiz & 0x7F) + 1;
        if precision > MAX_STATED_PRECISION {
            return Ok(None);
        }
        unsupported |= precision > MAX_PRECISION;
        components.push(ComponentSize {
            precision,
            is_signed: ssiz & 0x80 != 0,
            horizontal_resolution: xrsiz,
            vertical_resolution: yrsiz,
        })?;
    }
    // Every component is read first: one no Ssiz states makes the segment
    // broken, whatever the others' precision.
    if unsupported {
        return Err(Error::UnsupportedPrecision);
    }
    // A uniformly subsampled image is decoded at the components'
    // resolution, not the reference grid's.
    let first = components.first().copied();
    let uniform = first.filter(|first| {
        components.iter().all(|component| {
            component.horizontal_resolution == first.horizontal_resolution
                && component.vertical_resolution == first.vertical_resolution
        })
    });
    let (x_shrink_factor, y_shrink_factor) = uniform.map_or((1, 1), |first| {
        (
            u32::from(first.horizontal_resolution),
            u32::from(first.vertical_resolution),
        )
    });
    Ok(Some(SizeData {
        reference_grid_width: xsiz,
        reference_grid_height: ysiz,
        image_area_x_offset: xosiz,
        image_area_y_offset: yosiz,
        tile_width: xtsiz,
        tile_height: ytsiz,
        tile_x_offset: xtosiz,
        tile_y_offset: ytosiz,
        components,
        x_shrink_factor,
        y_shrink_factor,
        x_resolution_shrink_factor: 1,
        y_resolution_shrink_factor: 1,
    }))
}

/// Reads `SPcod` or `SPcoc` (T.800 Table A.15) and the precinct sizes.
fn coding_style_parameters(
    reader: &mut CodestreamReader<'_>,
    flags: CodingStyleFlags,
) -> Option<CodingStyleParameters> {
    let decomposition_levels = reader.read_byte()?;
    if decomposition_levels > MAX_DECOMPOSITION_LEVELS {
        return None;
    }
    let code_block_width = reader.read_byte()?.checked_add(2)?;
    let code_block_height = reader.read_byte()?.checked_add(2)?;
    // T.800 A.6.1: each exponent at most 10, their sum at most 12.
    if code_block_width > 10 || code_block_height > 10 || code_block_width + code_block_height > 12
    {
        return None;
    }
    let code_block_style = CodeBlockStyle::from_byte(reader.read_byte()?);
    let wavelet = Wavelet::from_byte(reader.read_byte()?)?;
    let mut precinct_exponents = [(MAX_PRECINCT_EXPONENT, MAX_PRECINCT_EXPONENT); MAX_RESOLUTIONS];
    if flags.has_precincts() {
        for exponents in precinct_exponents
            .iter_mut()
            .take(usize::from(decomposition_levels) + 1)
        {
            let size = reader.read_byte()?;
            *exponents = (size & 0xF, size >> 4);
        }
    }
    Some(CodingStyleParameters {
        decomposition_levels,
        code_block_width,
        code_block_height,
        code_block_style,
        wavelet,
        precinct_exponents,
    })
}

/// Reads a PPM marker segment (T.800 A.7.4): its Zppm and its bytes.
fn ppm_marker<'a>(reader: &mut CodestreamReader<'a>) -> Option<(u8, &'a [u8])> {
    let length = reader.read_u16()?.checked_sub(2)?;
    reader
        .read_bytes(usize::from(length))?
        .split_first()
        .map(|(index, data)| (*index, data))
}

/// The PPM segments' bytes in the order of their Zppm, and each
/// tile-part's packet headers in them: a header may continue in the next
/// segment, so the bytes are joined first.
fn ppm_packets(
    markers: &mut HeldVec<(u8, &[u8])>,
    budget: &Budget,
) -> Result<(HeldVec<u8>, HeldVec<Range<usize>>), Error> {
    markers.sort_by_key(|(index, _)| *index);
    let mut data = HeldVec::new(budget);
    for (_, bytes) in markers.iter() {
        data.extend_from_slice(bytes)?;
    }
    let mut packets = HeldVec::new(budget);
    let mut reader = CodestreamReader::new(&data);
    while !reader.at_end() {
        budget.spend(1)?;
        let range = (|| {
            let length = usize::try_from(reader.read_u32()?).ok()?;
            let start = reader.offset();
            reader.skip_bytes(length)?;
            Some(start..start + length)
        })()
        .ok_or(Error::BrokenMarker("PPM"))?;
        packets.push(range)?;
    }
    Ok((data, packets))
}

/// Reads `SPqcd` or `SPqcc` (T.800 Tables A.28 to A.30): the guard bits of
/// the style byte and the step sizes in `remaining` bytes.
fn quantisation_parameters(
    reader: &mut CodestreamReader<'_>,
    style_byte: u8,
    remaining: usize,
) -> Option<QuantisationInfo> {
    let style = QuantisationStyle::from_byte(style_byte & 0x1F)?;
    let guard_bits = style_byte >> 5;
    // T.800 Table A.30: five bits of exponent, eleven of mantissa.
    let expounded = |value: u16| StepSize {
        exponent: value >> 11,
        mantissa: value & 0x7FF,
    };
    let mut info = QuantisationInfo {
        style,
        guard_bits,
        step_sizes: [StepSize::default(); MAX_STEP_SIZES],
        step_size_count: 0,
    };
    let mut keep = |step: StepSize| {
        if let Some(slot) = info.step_sizes.get_mut(usize::from(info.step_size_count)) {
            *slot = step;
            info.step_size_count += 1;
        }
    };
    match style {
        // T.800 Table A.29: the exponent in the upper five bits.
        QuantisationStyle::None => {
            for &value in reader.read_bytes(remaining)? {
                keep(StepSize {
                    mantissa: 0,
                    exponent: u16::from(value >> 3),
                });
            }
        }
        QuantisationStyle::ScalarDerived => keep(expounded(reader.read_u16()?)),
        QuantisationStyle::ScalarExpounded => {
            for _ in 0..remaining / 2 {
                keep(expounded(reader.read_u16()?));
            }
        }
    }
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::{MAX_DECOMPOSITION_LEVELS, MAX_REDUCTION};

    /// Verifies: REQ-PDF-25. Technique: boundary. Oracle: specification
    /// (T.800 Table A.15 lets a coding style state 32 decomposition
    /// levels; the factor of a reduction, 2 to it, is held in a `u32`, so
    /// the reduction is bounded below 32, where the factor would overflow).
    #[test]
    fn the_most_reduction_has_a_factor_a_u32_holds() {
        assert_eq!(1_u32.checked_shl(u32::from(MAX_REDUCTION)), Some(1 << 31));
        assert_eq!(1_u32.checked_shl(u32::from(MAX_DECOMPOSITION_LEVELS)), None);
    }
}
