// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-jpeg2000`: `hayro-jpeg2000/src/jp2/mod.rs`; the boxes' lists
//! held of the budget and the reading without a strict mode are atomos's own.
//!
//! The JP2 file format (T.800 Annex I): the signature and file type
//! boxes, the header box's colour specification, palette, component
//! mapping and channel definition, and the contiguous codestream.

mod boxes;
pub(crate) mod channel_definition;
pub(crate) mod colour;
pub(crate) mod component_mapping;
pub(crate) mod palette;

use atomos_budget::{Budget, HeldVec};

use crate::codestream::{self, Codestream};
use crate::reader::CodestreamReader;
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
    pub(crate) channel_definition: Option<HeldVec<ChannelDefinition>>,
    pub(crate) palette: Option<Palette>,
    pub(crate) component_mapping: Option<HeldVec<ComponentMapping>>,
}

/// Reads the boxes of a JP2 header box (T.800 I.5.3), which is `cut`
/// where the data end inside it: a child they end inside, its header or
/// its contents, is then [`Error::Truncated`]; in a whole header box, a
/// child whose header passes its end breaks it.
fn header_boxes<'a>(
    data: &'a [u8],
    cut: bool,
    settings: &mut Settings,
    budget: &Budget,
) -> Result<ImageBoxes<'a>, Error> {
    const CUT: Error = Error::Truncated("inside the JP2 header box");
    let mut found = ImageBoxes::default();
    let mut inner = CodestreamReader::new(data);
    while !inner.at_end() {
        budget.spend(1)?;
        let child =
            boxes::read(&mut inner).map_err(|_| if cut { CUT } else { Error::BrokenBox })?;
        // A child the data end inside -- it runs past a cut header box's
        // end -- says so where it cannot be read.
        let ended = |error: Error| {
            if cut && child.cut && error == Error::BrokenBox {
                CUT
            } else {
                error
            }
        };
        match child.box_type {
            // A broken channel definition or palette is ignored, as other
            // readers do.
            boxes::CHANNEL_DEFINITION => {
                found.channel_definition =
                    ignored_if_broken(channel_definition::read(child.data, budget))?;
            }
            boxes::PALETTE => {
                found.palette = ignored_if_broken(palette::read(child.data, budget))?;
                settings.target_size = None;
            }
            // The first colour specification is the one read (T.800
            // I.5.3.3).
            boxes::COLOUR_SPECIFICATION if found.colour_specification.is_none() => {
                found.colour_specification = Some(colour::read(child.data).map_err(ended)?);
            }
            boxes::COMPONENT_MAPPING => {
                found.component_mapping =
                    Some(component_mapping::read(child.data, budget).map_err(ended)?);
            }
            _ => {}
        }
    }
    Ok(found)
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

/// Reads a JP2 file: its boxes and its codestream's main header. The
/// header box is read before the codestream, wherever the file places it,
/// so that a palette turns decode-time scaling off before the reduction is
/// chosen: a reduced resolution would mix the indices (attack-r30, pdf.md
/// D14). T.800 I.2.2 places the header box first; a file that places it
/// after the codestream decodes as the same file in that order would. The
/// first header box and the first codestream box are read, the others
/// passed over (I.5.3 allows one header box; I.5.4 has a reader decode
/// the first codestream).
///
/// # Errors
///
/// [`Error::Truncated`] where the data end inside the header box, or
/// inside a box before the file's header box and codestream box are read;
/// [`Error::NoCodestream`] where the file, read to its end, lacks either;
/// the error of a box or of the codestream's main header.
pub(crate) fn read<'a>(
    data: &'a [u8],
    settings: &Settings,
    budget: &Budget,
) -> Result<(ImageBoxes<'a>, Codestream<'a>), Error> {
    let mut reader = CodestreamReader::new(data);
    // The caller found the signature box's length and type.
    boxes::read(&mut reader)?;
    let file_type = boxes::read(&mut reader)?;
    if file_type.box_type != boxes::FILE_TYPE {
        return Err(Error::NoFileType);
    }

    let mut header = None;
    let mut codestream = None;
    let mut cut = file_type.cut;
    while !reader.at_end() {
        budget.spend(1)?;
        // A box that says what cannot be ends the file, as other readers
        // read it.
        let current = match boxes::read(&mut reader) {
            Ok(current) => current,
            Err(Error::Truncated(_)) => {
                cut = true;
                break;
            }
            Err(_) => break,
        };
        cut |= current.cut;
        match current.box_type {
            boxes::JP2_HEADER if header.is_none() => header = Some(current),
            boxes::CONTIGUOUS_CODESTREAM if codestream.is_none() => {
                codestream = Some(current.data);
            }
            _ => {}
        }
    }
    let mut settings = *settings;
    let image_boxes = match header {
        Some(header) => Some(header_boxes(
            header.data,
            header.cut,
            &mut settings,
            budget,
        )?),
        None => None,
    };
    if cut && (image_boxes.is_none() || codestream.is_none()) {
        return Err(Error::Truncated("before the JP2 file's codestream"));
    }
    let mut image_boxes = image_boxes.ok_or(Error::NoCodestream)?;
    let codestream = codestream.ok_or(Error::NoCodestream)?;
    let codestream = codestream::read(codestream, &settings, budget)?;
    // A palette without a component mapping maps component 0 through each
    // of its columns.
    if let Some(palette) = &image_boxes.palette
        && image_boxes.component_mapping.is_none()
    {
        let mut mapping = HeldVec::new(budget);
        for column in 0..palette.depths.len() {
            mapping.push(ComponentMapping {
                component: 0,
                kind: MappingKind::Palette {
                    column: u8::try_from(column).unwrap_or(u8::MAX),
                },
            })?;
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
