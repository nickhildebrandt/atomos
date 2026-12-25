// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `jp2::cdef` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the definitions held of the budget are atomos's own.

//! The channel definition box (T.800 I.5.3.6): for each channel, whether
//! it is a colour or an opacity, and which colour it is.

use atomos_budget::Budget;

use crate::Error;
use crate::held::{Held, spend, wide};
use crate::reader::BitReader;

/// A channel's definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ChannelDefinition {
    pub(crate) channel: u16,
    pub(crate) opacity: bool,
    /// The colour it is, from 1; `u16::MAX` -- after every colour -- for
    /// one of the whole image.
    pub(crate) association: u16,
}

/// Reads a channel definition box: N, then Cn, Typ and Asoc for each
/// channel, the channels 0 to N - 1 each once.
pub(crate) fn read(data: &[u8], budget: &Budget) -> Result<Held<ChannelDefinition>, Error> {
    let mut reader = BitReader::new(data);
    let count = usize::from(reader.read_u16().ok_or(Error::BrokenBox)?);
    if count == 0 || reader.tail().unwrap_or_default().len() < count * 6 {
        return Err(Error::BrokenBox);
    }
    let mut definitions = Held::new(budget);
    spend(budget, wide(count))?;
    definitions.make_room(budget, count)?;
    for _ in 0..count {
        let channel = reader.read_u16().ok_or(Error::BrokenBox)?;
        let opacity = match reader.read_u16() {
            Some(0) => false,
            Some(1) => true,
            _ => return Err(Error::BrokenBox),
        };
        let association = match reader.read_u16() {
            Some(0) => u16::MAX,
            Some(u16::MAX) | None => return Err(Error::BrokenBox),
            Some(colour) => colour,
        };
        definitions.push(
            budget,
            ChannelDefinition {
                channel,
                opacity,
                association,
            },
        )?;
    }
    definitions.sort_by_key(|definition| definition.channel);
    if definitions
        .iter()
        .enumerate()
        .any(|(index, definition)| usize::from(definition.channel) != index)
    {
        return Err(Error::BrokenBox);
    }
    Ok(definitions)
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits};

    use super::{ChannelDefinition, read};
    use crate::Error;

    /// The box of `entries`, each Cn, Typ and Asoc, after N = `count`.
    fn box_of(count: u16, entries: &[[u16; 3]]) -> Vec<u8> {
        let mut data = count.to_be_bytes().to_vec();
        for value in entries.iter().flatten() {
            data.extend_from_slice(&value.to_be_bytes());
        }
        data
    }

    /// Verifies: REQ-PDF-19. Technique: decision-table. Oracle: specification.
    /// (T.800 I.5.3.6: N of 0, fewer entries than N, a Typ neither colour
    /// nor opacity, an Asoc of 0xFFFF and a channel named twice are
    /// refused; a whole-image opacity is put after every colour.)
    #[test]
    fn a_channel_definition_is_read_or_refused_as_its_entries_say() {
        let budget = Budget::new(Limits::UNLIMITED);
        for (data, why) in [
            (box_of(0, &[]), "no channel"),
            (box_of(2, &[[0, 0, 1]]), "an entry short"),
            (box_of(1, &[[0, 2, 1]]), "premultiplied opacity"),
            (box_of(1, &[[0, 0, 0xFFFF]]), "an unspecified association"),
            (box_of(2, &[[0, 0, 1], [0, 1, 0]]), "channel 0 twice"),
        ] {
            assert_eq!(
                read(&data, &budget).map(|definitions| definitions.len()),
                Err(Error::BrokenBox),
                "{why}"
            );
        }
        let definitions =
            read(&box_of(2, &[[1, 1, 0], [0, 0, 1]]), &budget).expect("the box reads");
        assert_eq!(
            definitions[..],
            [
                ChannelDefinition {
                    channel: 0,
                    opacity: false,
                    association: 1
                },
                ChannelDefinition {
                    channel: 1,
                    opacity: true,
                    association: u16::MAX
                },
            ]
        );
    }
}
