// SPDX-License-Identifier: Apache-2.0

//! atomos's element as a process registers it, the decoder a player is
//! given for a stream, read against this machine's own registry, and the
//! element through a seek of a Matroska file, its pictures held in a queue
//! before a sink that reads a video meta.

mod common;

use atomos_av1_decoder::choice::Kind;
use atomos_av1_decoder::{Error, FRAMING, SOFTWARE, decoder, register};
use gstreamer as gst;
use gstreamer::prelude::*;

use common::{atomos, caps, counted, fixture, make};

/// An AV1 stream of 8 bits in 4:2:0, as `av1parse` says one.
const ORDINARY: &str = "video/x-av1, stream-format=(string)obu-stream, alignment=(string)tu, \
                        profile=(string)main, chroma-format=(string)4:2:0, \
                        bit-depth-luma=(uint)8, bit-depth-chroma=(uint)8, parsed=(boolean)true";

/// Whether this machine's registry has a graphics card's AV1 decoder that
/// takes `stream`, however it is framed: what decides the kind a player is
/// given.
fn a_card_takes(stream: &gst::Caps) -> bool {
    let mut stream = stream.clone();
    for structure in stream.make_mut().iter_mut() {
        structure.remove_fields(FRAMING);
    }
    gst::ElementFactory::factories_with_type(gst::ElementFactoryType::DECODER, gst::Rank::NONE)
        .iter()
        .any(|factory| {
            factory.plugin_name().as_deref() == Some("va")
                && factory.klass().contains("Hardware")
                && factory.can_sink_any_caps(&stream)
        })
}

/// Verifies: R22.18. Technique: state-transition. Oracle: observation.
#[test]
fn atomos_s_element_is_registered_once_by_the_program_itself_at_rank_none() {
    register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let factory = gst::ElementFactory::find(SOFTWARE)
        .unwrap_or_else(|| panic!("{SOFTWARE} is not in the registry"));
    assert_eq!(factory.plugin(), None, "registered by a plugin");
    assert_eq!(factory.rank(), gst::Rank::NONE);
    assert_eq!(factory.klass(), "Codec/Decoder/Video");
    let named = gst::Registry::get()
        .features(gst::ElementFactory::static_type())
        .iter()
        .filter(|feature| feature.name() == SOFTWARE)
        .count();
    assert_eq!(named, 1, "registered twice");
}

/// Verifies: R22.18. Technique: partition. Oracle: observation.
#[test]
fn an_av1_stream_is_given_the_card_s_decoder_where_one_takes_it_and_atomos_s_otherwise() {
    register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let stream = caps(ORDINARY);
    let given = decoder(&stream).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let factory = given
        .element
        .factory()
        .unwrap_or_else(|| panic!("an element without a factory"));
    println!("{ORDINARY}: {} ({})", factory.name(), given.kind.word());
    if a_card_takes(&stream) {
        assert_eq!(given.kind, Kind::Hardware);
        assert_eq!(factory.plugin_name().as_deref(), Some("va"));
    } else {
        assert_eq!(given.kind, Kind::Software);
        assert_eq!(factory.name(), SOFTWARE);
    }
    assert!(
        given
            .element
            .static_pad("sink")
            .is_some_and(|pad| pad.query_accept_caps(&stream))
    );
}

/// Verifies: R22.18. Technique: partition. Oracle: specification.
#[test]
fn a_stream_that_is_not_av1_is_given_no_decoder_and_named() {
    register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for description in [
        "video/x-vp9",
        "video/x-h264, stream-format=(string)byte-stream",
        "audio/x-opus",
    ] {
        match decoder(&caps(description)) {
            Err(Error::Untaken { stream }) => assert_eq!(stream, caps(description).to_string()),
            other => panic!("{description}: {other:?}"),
        }
    }
}

/// Verifies: R22.18. Technique: state-transition. Oracle: observation.
#[test]
fn a_seek_flushes_dav1d_and_the_stream_plays_on_to_its_end_and_lets_every_picture_go() {
    register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let pipeline = gst::Pipeline::new();
    let source = gst::ElementFactory::make("filesrc")
        .property("location", fixture("av1-1-b8-03-sizeup.mkv"))
        .build()
        .unwrap_or_else(|error| panic!("filesrc: {}", atomos_error::said(&error)));
    let reader = make("matroskademux");
    let sink = gst::ElementFactory::make("fakevideosink")
        .property("sync", false)
        .build()
        .unwrap_or_else(|error| panic!("fakevideosink: {}", atomos_error::said(&error)));
    let decoder = atomos();
    let chain = [make("av1parse"), decoder.clone(), make("queue"), sink];
    pipeline
        .add_many([&source, &reader])
        .unwrap_or_else(|error| panic!("the pipeline: {}", atomos_error::said(&error)));
    pipeline
        .add_many(&chain)
        .unwrap_or_else(|error| panic!("the pipeline: {}", atomos_error::said(&error)));
    source
        .link(&reader)
        .unwrap_or_else(|error| panic!("matroskademux: {}", atomos_error::said(&error)));
    gst::Element::link_many(&chain)
        .unwrap_or_else(|error| panic!("the pipeline: {}", atomos_error::said(&error)));
    let parser = chain[0]
        .static_pad("sink")
        .unwrap_or_else(|| panic!("av1parse has no sink pad"));
    reader.connect_pad_added(move |_, pad| {
        let _ = pad.link(&parser);
    });
    pipeline
        .set_state(gst::State::Paused)
        .unwrap_or_else(|error| panic!("paused: {}", atomos_error::said(&error)));
    let (prerolled, _, _) = pipeline.state(gst::ClockTime::from_seconds(30));
    assert_eq!(prerolled, Ok(gst::StateChangeSuccess::Success));
    // Paused, the sink holds its first picture and the queue those after.
    assert!(counted(&decoder, "held") > 0);
    pipeline
        .seek_simple(gst::SeekFlags::FLUSH, gst::ClockTime::ZERO)
        .unwrap_or_else(|error| panic!("the seek: {}", atomos_error::said(&error)));
    pipeline
        .set_state(gst::State::Playing)
        .unwrap_or_else(|error| panic!("playing: {}", atomos_error::said(&error)));
    let bus = pipeline
        .bus()
        .unwrap_or_else(|| panic!("a pipeline without a bus"));
    let ended = bus.timed_pop_filtered(
        gst::ClockTime::from_seconds(60),
        &[gst::MessageType::Eos, gst::MessageType::Error],
    );
    let _ = pipeline.set_state(gst::State::Null);
    assert_eq!(
        ended.map(|message| message.type_()),
        Some(gst::MessageType::Eos)
    );
    assert_eq!(counted(&decoder, "held"), 0);
}
