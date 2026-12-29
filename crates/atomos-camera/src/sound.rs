// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `src/widgets/camera.rs`; ported to Rust, played by a pipeline of the base
//! and good plugins.
//!
//! The shutter's sound: upstream's `camera-shutter.wav`
//! (`data/resources/sounds/`, played by `gtk::MediaFile` in
//! `src/widgets/camera.rs`), played where the person keeps the setting on
//! (`play-shutter-sound`, upstream's, on by default).
//!
//! The sound is carried in the program, as upstream carries it in its
//! resources, and played by a pipeline of the base and good plugins,
//! `giostreamsrc ! wavparse ! audioconvert ! audioresample`, on the
//! session's default output as an event sound ([`crate::devices`]): no
//! media backend of GTK's, and nothing read from a file at the time.
//! A sound that cannot be played is said in the journal, and the picture
//! is taken all the same.

use gstreamer::prelude::*;

use crate::devices::SpeakerMaker;

/// The shutter's sound, upstream's: 16-bit PCM in RIFF WAVE.
pub const SHUTTER: &[u8] = include_bytes!("../data/sounds/camera-shutter.wav");

/// Why the sound could not be played.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An element could not be made or linked: a plugin is missing.
    #[error("the shutter's sound could not be built")]
    Built(#[from] glib::BoolError),
    /// The pipeline refused to play: no output answered.
    #[error("the shutter's sound could not be played")]
    State(#[from] gstreamer::StateChangeError),
    /// The pipeline has no bus to say its end on.
    #[error("the shutter's sound has no bus")]
    Bus,
}

/// A sound while it plays: its pipeline, stopped when it ends, and the
/// watch of its bus, which goes with it.
#[derive(Debug)]
pub struct Sound {
    /// The pipeline.
    graph: gstreamer::Pipeline,
    /// The watch of its bus.
    _watch: gstreamer::bus::BusWatchGuard,
}

impl Sound {
    /// Plays the shutter's sound on the sink `speaker` makes.
    ///
    /// # Errors
    ///
    /// Where an element is missing, or the pipeline refuses to play.
    pub fn shutter(speaker: SpeakerMaker) -> Result<Self, Error> {
        let graph = gstreamer::Pipeline::with_name("shutter-sound");
        let stream = gio::MemoryInputStream::from_bytes(&glib::Bytes::from_static(SHUTTER));
        let source = gstreamer::ElementFactory::make("giostreamsrc")
            .property("stream", &stream)
            .build()?;
        let parse = gstreamer::ElementFactory::make("wavparse").build()?;
        let convert = gstreamer::ElementFactory::make("audioconvert").build()?;
        let resample = gstreamer::ElementFactory::make("audioresample").build()?;
        let sink = speaker()?;
        graph.add_many([&source, &parse, &convert, &resample, &sink])?;
        gstreamer::Element::link_many([&source, &parse, &convert, &resample, &sink])?;
        let bus = graph.bus().ok_or(Error::Bus)?;
        // The sound ends by itself: its end, or its failure, stops it.
        let watch = bus.add_watch_local(glib::clone!(
            #[weak]
            graph,
            #[upgrade_or]
            glib::ControlFlow::Break,
            move |_, message| {
                if matches!(
                    message.view(),
                    gstreamer::MessageView::Eos(_) | gstreamer::MessageView::Error(_)
                ) {
                    let _ = graph.set_state(gstreamer::State::Null);
                }
                glib::ControlFlow::Continue
            }
        ))?;
        crate::pipeline::played(&graph)?;
        Ok(Self {
            graph,
            _watch: watch,
        })
    }

    /// Whether it still plays.
    #[must_use]
    pub fn is_playing(&self) -> bool {
        self.graph.current_state() == gstreamer::State::Playing
    }
}

impl Drop for Sound {
    fn drop(&mut self) {
        let _ = self.graph.set_state(gstreamer::State::Null);
    }
}
