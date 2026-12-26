// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `jp2` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the boxes' lists held of the budget and the reading without a strict
// mode are atomos's own.

//! The JP2 file format (T.800 Annex I): the signature and file type
//! boxes, the header box's colour specification, palette, component
//! mapping and channel definition, and the contiguous codestream.

mod boxes;
pub(crate) mod channel_definition;
pub(crate) mod colour;
pub(crate) mod component_mapping;
pub(crate) mod palette;

use atomos_budget::Budget;

use crate::codestream::{self, Codestream};
use crate::held::Held;
use crate::reader::BitReader;
use crate::{Error, Settings};
use channel_definition::ChannelDefinition;
use colour::ColourSpecification;
use component_mapping::{ComponentMapping, MappingKind};
use palette::Palette;

/// The boxes of the JP2 header that say how the components become an
/// image.
#[derive(Debug, Default)]
pub(crate) struct ImageBoxes<'a> {
    pub(crate) colour_specification: Option<ColourSpecification<'a>>,
    pub(crate) channel_definition: Option<Held<ChannelDefinition>>,
    pub(crate) palette: Option<Palette>,
    pub(crate) component_mapping: Option<Held<ComponentMapping>>,
}

/// What a box read gave, or none where the box is broken; the budget's
/// stop stays a stop.
fn ignored_if_broken<T>(read: Result<T, Error>) -> Result<Option<T>, Error> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(Error::Stopped(stop)) => Err(Error::Stopped(stop)),
        Err(_) => Ok(None),
    }
}

/// Reads a JP2 file: its boxes and its codestream's main header. A
/// palette turns decode-time scaling off: a reduced resolution would mix
/// the indices.
pub(crate) fn read<'a>(
    data: &'a [u8],
    settings: &Settings,
    budget: &Budget,
) -> Result<(ImageBoxes<'a>, Codestream<'a>), Error> {
    let mut settings = *settings;
    let mut reader = BitReader::new(data);
    // The caller found the signature box's length and type.
    boxes::read(&mut reader).ok_or(Error::BrokenBox)?;
    let file_type = boxes::read(&mut reader).ok_or(Error::BrokenBox)?;
    if file_type.box_type != boxes::FILE_TYPE {
        return Err(Error::NoFileType);
    }

    let mut image_boxes = None;
    let mut codestream = None;
    while !reader.at_end() {
        budget.spend(1)?;
        let Some(current) = boxes::read(&mut reader) else {
            break;
        };
        match current.box_type {
            boxes::JP2_HEADER => {
                let mut found = ImageBoxes::default();
                let mut inner = BitReader::new(current.data);
                while !inner.at_end() {
                    budget.spend(1)?;
                    let child = boxes::read(&mut inner).ok_or(Error::BrokenBox)?;
                    match child.box_type {
                        // A broken channel definition or palette is
                        // ignored, as other readers do.
                        boxes::CHANNEL_DEFINITION => {
                            found.channel_definition =
                                ignored_if_broken(channel_definition::read(child.data, budget))?;
                        }
                        boxes::PALETTE => {
                            found.palette = ignored_if_broken(palette::read(child.data, budget))?;
                            settings.target_size = None;
                        }
                        // The first colour specification is the one read
                        // (T.800 I.5.3.3).
                        boxes::COLOUR_SPECIFICATION if found.colour_specification.is_none() => {
                            found.colour_specification = Some(colour::read(child.data)?);
                        }
                        boxes::COMPONENT_MAPPING => {
                            found.component_mapping =
                                Some(component_mapping::read(child.data, budget)?);
                        }
                        _ => {}
                    }
                }
                image_boxes = Some(found);
            }
            boxes::CONTIGUOUS_CODESTREAM => {
                codestream = Some(codestream::read(current.data, &settings, budget)?);
            }
            _ => {}
        }
    }
    let mut image_boxes = image_boxes.ok_or(Error::NoCodestream)?;
    let codestream = codestream.ok_or(Error::NoCodestream)?;
    // A palette without a component mapping maps component 0 through each
    // of its columns.
    if let Some(palette) = &image_boxes.palette
        && image_boxes.component_mapping.is_none()
    {
        let mut mapping = Held::new(budget);
        for column in 0..palette.depths.len() {
            mapping.push(
                budget,
                ComponentMapping {
                    component: 0,
                    kind: MappingKind::Palette {
                        column: u8::try_from(column).unwrap_or(u8::MAX),
                    },
                },
            )?;
        }
        image_boxes.component_mapping = Some(mapping);
    }
    Ok((image_boxes, codestream))
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Cancelled, Stop};

    use super::ignored_if_broken;
    use crate::Error;

    /// Verifies: REQ-PDF-18. Technique: decision-table. Oracle: specification.
    /// (A broken channel definition or palette is ignored; the budget's
    /// stop is not.)
    #[test]
    fn a_broken_box_is_ignored_and_a_stop_is_not() {
        assert_eq!(ignored_if_broken(Ok(3)), Ok(Some(3)));
        assert_eq!(ignored_if_broken::<u8>(Err(Error::BrokenBox)), Ok(None));
        let stop = Error::Stopped(Stop::Cancelled(Cancelled {
            generation: 0,
            current: 1,
        }));
        assert_eq!(ignored_if_broken::<u8>(Err(stop)), Err(stop));
    }
}
