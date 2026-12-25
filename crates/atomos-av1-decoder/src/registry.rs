// SPDX-License-Identifier: Apache-2.0
//
// In part from gst-plugin-dav1d 0.15.4 (gst-plugins-rs), Copyright (C)
// 2019 Philippe Normand and the gst-plugins-rs contributors, under MIT OR
// Apache-2.0, taken under Apache-2.0; the notices are in this crate's
// ATTRIBUTION.md. Adopted and changed for atomos as decision 0272 records:
// the registration of `src/lib.rs`'s plugin, here the element registered
// by the program itself with no plugin, at rank none; the registry read
// and the decoder made are atomos's own.

//! atomos's AV1 decoder registered in this process, the registry read for
//! what it offers, and the chosen decoder made ([`crate::choice`]).

use std::sync::OnceLock;

use gstreamer as gst;
use gstreamer::prelude::*;

use crate::choice::{self, Kind, Offered};
use crate::element::Av1Decoder;

/// atomos's AV1 decoder, as the program that decodes registers it: a name
/// of atomos's own, so that no plugin of another project's can stand in
/// for it.
pub const SOFTWARE: &str = "atomosav1dec";

/// Why no AV1 decoder was made.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `GStreamer` could not start.
    #[error("GStreamer could not start")]
    Started(#[source] gst::glib::Error),
    /// atomos's decoder could not be registered in this process.
    #[error("atomos's AV1 decoder could not be registered")]
    Registered(#[source] gst::glib::BoolError),
    /// No decoder a player makes takes the stream.
    #[error("no AV1 decoder takes the stream {stream}")]
    Untaken {
        /// The stream's caps, as `GStreamer` writes them.
        stream: String,
    },
    /// The chosen decoder's element could not be made: a card's, whose
    /// plugin the registry lists but which no longer loads. `GStreamer`
    /// names the factory.
    #[error("the AV1 decoder could not be made")]
    Made(#[from] gst::glib::BoolError),
}

/// The decoder made for a stream, with its kind.
#[derive(Debug)]
pub struct Decoder {
    /// The element, in no bin yet.
    pub element: gst::Element,
    /// Whether it decodes on the graphics card or in dav1d.
    pub kind: Kind,
}

/// atomos's decoder, registered once in this process, whatever thread
/// asks first; a refusal is kept, and said again to every caller.
static REGISTERED: OnceLock<Result<(), gst::glib::BoolError>> = OnceLock::new();

/// Registers atomos's AV1 decoder in this process's registry -- with no
/// plugin, so no file holds it, and at rank none, so that nothing
/// autoplugging in this process makes it -- starting `GStreamer` where it
/// has not started yet; a second call registers nothing again.
///
/// # Errors
///
/// [`Error::Started`] where `GStreamer` cannot start, and
/// [`Error::Registered`] where the registry refuses the element.
pub fn register() -> Result<(), Error> {
    gst::init().map_err(Error::Started)?;
    REGISTERED
        .get_or_init(|| {
            gst::Element::register(None, SOFTWARE, gst::Rank::NONE, Av1Decoder::static_type())
        })
        .clone()
        .map_err(Error::Registered)
}

/// The decoder a player makes for an AV1 stream of the caps `stream`:
/// the graphics card's where one takes it, else atomos's over dav1d
/// ([`software`]; rulebook R22.18). The caps are the parser's or the
/// demuxer's, so that a profile, a bit depth or a size the card does not
/// decode is seen before it is chosen; their framing ([`FRAMING`]) is
/// the parser's to convert, and chooses nothing.
///
/// # Errors
///
/// As [`register`]; [`Error::Untaken`] where no decoder a player makes
/// takes the stream, which is not AV1; and [`Error::Made`] where the
/// chosen element cannot be made.
pub fn decoder(stream: &gst::CapsRef) -> Result<Decoder, Error> {
    register()?;
    let factories = gst::ElementFactory::factories_with_type(
        gst::ElementFactoryType::DECODER | gst::ElementFactoryType::MEDIA_VIDEO,
        gst::Rank::NONE,
    );
    let asked = unframed(stream);
    let read: Vec<Read> = factories
        .iter()
        .map(|factory| Read::of(factory, &asked))
        .collect();
    let offered: Vec<Offered<'_>> = read.iter().map(Read::offered).collect();
    let av1 = stream
        .structure(0)
        .is_some_and(|structure| structure.name() == "video/x-av1");
    let Some((place, kind)) = choice::chosen(&offered, av1) else {
        return Err(Error::Untaken {
            stream: stream.to_string(),
        });
    };
    Ok(Decoder {
        element: read[place].factory.create().build()?,
        kind,
    })
}

/// atomos's AV1 decoder over dav1d, registered in this process where it
/// is not yet.
///
/// # Errors
///
/// As [`register`], and [`Error::Made`] where the element cannot be made.
pub fn software() -> Result<gst::Element, Error> {
    register()?;
    Ok(gst::ElementFactory::make(SOFTWARE).build()?)
}

/// The fields of AV1's caps that say how a stream is framed -- as OBUs or
/// Annex B, a temporal unit or a frame at a time -- rather than what it
/// is: `av1parse` turns one framing into another for the decoder after it,
/// so a decoder is not chosen by them.
pub const FRAMING: [&str; 2] = ["stream-format", "alignment"];

/// `stream` without its framing ([`FRAMING`]).
fn unframed(stream: &gst::CapsRef) -> gst::Caps {
    let mut caps = stream.to_owned();
    for structure in caps.make_mut().iter_mut() {
        structure.remove_fields(FRAMING);
    }
    caps
}

/// What the choice reads of a factory, held while the choice borrows it.
struct Read {
    factory: gst::ElementFactory,
    name: String,
    plugin: Option<String>,
    hardware: bool,
    rank: i32,
    takes: bool,
}

impl Read {
    /// `factory` as the registry offers it, for a stream of `stream`.
    fn of(factory: &gst::ElementFactory, stream: &gst::CapsRef) -> Self {
        Self {
            factory: factory.clone(),
            name: factory.name().to_string(),
            plugin: factory.plugin_name().map(|name| name.to_string()),
            hardware: factory.klass().split('/').any(|word| word == "Hardware"),
            rank: factory.rank().into(),
            takes: factory.can_sink_any_caps(stream),
        }
    }

    /// The record the choice reads.
    fn offered(&self) -> Offered<'_> {
        Offered {
            factory: &self.name,
            plugin: self.plugin.as_deref(),
            hardware: self.hardware,
            rank: self.rank,
            takes: self.takes,
        }
    }
}
