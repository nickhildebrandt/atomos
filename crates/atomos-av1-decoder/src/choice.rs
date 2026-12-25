// SPDX-License-Identifier: Apache-2.0

//! Which AV1 decoder a player makes for a stream, from what the registry
//! offers: pure, without `GStreamer` (rulebook R22.18, decision 0272).
//!
//! Two kinds of decoder are made, and nothing else ([`kind`]): the
//! graphics card's, an element of `GStreamer`'s `va` plugin whose class
//! says hardware, and atomos's own over dav1d, registered by the program
//! itself with no plugin. libaom's `av1dec`, a decoder of any other
//! plugin, and an element of atomos's name that a plugin registered are
//! none of them, so no choice can name them. Of those whose sink takes the
//! stream ([`chosen`]), the graphics card's come first -- of several, the
//! highest rank, then the name, so that a choice is the same however the
//! registry orders its list -- and dav1d after them.

/// The plugin of the graphics card's decoders: `GStreamer`'s VA-API
/// plugin, of its bad set.
pub const HARDWARE_PLUGIN: &str = "va";

/// The kinds of AV1 decoder a player makes, in the order they are
/// chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// The graphics card's own, through VA-API.
    Hardware,
    /// atomos's own over dav1d, registered by the program that decodes.
    Software,
}

impl Kind {
    /// The word a player's debug interface and a journal line give it
    /// (rulebook R22.21).
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Hardware => "hardware",
            Self::Software => "software",
        }
    }
}

/// A decoder of AV1 as the registry offers it: a record of what the
/// choice reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offered<'a> {
    /// The element's factory, as the registry names it.
    pub factory: &'a str,
    /// The plugin that registered it; `None` where the program registered
    /// it itself.
    pub plugin: Option<&'a str>,
    /// Whether the element's class says it decodes on hardware.
    pub hardware: bool,
    /// Its rank.
    pub rank: i32,
    /// Whether its sink takes the stream.
    pub takes: bool,
}

/// What kind of decoder `offered` is, if it is one a player makes at all.
#[must_use]
pub fn kind(offered: &Offered<'_>) -> Option<Kind> {
    match offered.plugin {
        Some(HARDWARE_PLUGIN) if offered.hardware => Some(Kind::Hardware),
        None if offered.factory == crate::SOFTWARE => Some(Kind::Software),
        _ => None,
    }
}

/// The decoder a player makes for a stream, AV1 or not (`av1`), of those
/// `offered`, as its place in `offered` and its kind: for an AV1 stream,
/// the graphics card's whose sink takes it -- the highest rank, then the
/// first name -- else atomos's own; and none for a stream of another
/// codec, which a card's decoder of that codec may well take.
#[must_use]
pub fn chosen(offered: &[Offered<'_>], av1: bool) -> Option<(usize, Kind)> {
    offered
        .iter()
        .enumerate()
        .filter(|(_, offered)| av1 && offered.takes)
        .filter_map(|(place, offered)| kind(offered).map(|kind| (place, offered, kind)))
        .min_by(|(_, one, one_kind), (_, other, other_kind)| {
            one_kind
                .cmp(other_kind)
                .then(other.rank.cmp(&one.rank))
                .then(one.factory.cmp(other.factory))
        })
        .map(|(place, _, kind)| (place, kind))
}
