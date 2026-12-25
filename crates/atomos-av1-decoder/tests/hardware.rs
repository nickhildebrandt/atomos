// SPDX-License-Identifier: Apache-2.0

//! The graphics card's decoder chosen before atomos's over dav1d, on a machine with no
//! graphics card: this process registers a plugin of the VA plugin's name
//! with a decoder of the class VA-API's have, which takes AV1's main
//! profile alone and a frame at a time, as a card's driver would offer it,
//! ranked above any card's own so that a machine with one chooses it too.
//! A process of its own, so that no other test's registry holds it.

mod common;

use atomos_av1_decoder::choice::Kind;
use atomos_av1_decoder::{SOFTWARE, decoder};
use gstreamer as gst;
use gstreamer::glib;
use gstreamer::prelude::*;

use common::caps;

/// The decoders a card's driver would offer.
mod card {
    use gstreamer::prelude::*;

    use super::{glib, gst};

    /// A decoder of the main profile.
    pub(super) mod main {
        use std::sync::LazyLock;

        use gstreamer::subclass::prelude::*;

        use super::{glib, gst};

        /// Its instance.
        #[derive(Debug, Default)]
        pub(in super::super) struct Decoder;

        #[glib::object_subclass]
        impl ObjectSubclass for Decoder {
            const NAME: &'static str = "AtomosTestMainAv1Decoder";
            type Type = super::MainDecoder;
            type ParentType = gst::Element;
        }

        impl ObjectImpl for Decoder {}
        impl GstObjectImpl for Decoder {}
        impl ElementImpl for Decoder {
            fn metadata() -> Option<&'static gst::subclass::ElementMetadata> {
                static METADATA: LazyLock<gst::subclass::ElementMetadata> = LazyLock::new(|| {
                    gst::subclass::ElementMetadata::new(
                        "A card's AV1 decoder",
                        "Codec/Decoder/Video/Hardware",
                        "Takes AV1's main profile",
                        "atomos",
                    )
                });
                Some(&METADATA)
            }

            fn pad_templates() -> &'static [gst::PadTemplate] {
                super::templates(
                    "video/x-av1, stream-format=(string)obu-stream, alignment=(string)frame, \
                     profile=(string)main",
                )
            }
        }
    }

    glib::wrapper! {
        /// A card's decoder of the main profile.
        pub(super) struct MainDecoder(ObjectSubclass<main::Decoder>) @extends gst::Element, gst::Object;
    }

    /// The pad templates of a decoder whose sink takes `sink`.
    fn templates(sink: &'static str) -> &'static [gst::PadTemplate] {
        let sink: gst::Caps = sink
            .parse()
            .unwrap_or_else(|error| panic!("{sink}: {}", atomos_error::said(&error)));
        let templates = vec![
            gst::PadTemplate::new(
                "sink",
                gst::PadDirection::Sink,
                gst::PadPresence::Always,
                &sink,
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            gst::PadTemplate::new(
                "src",
                gst::PadDirection::Src,
                gst::PadPresence::Always,
                &gst::Caps::new_empty_simple("video/x-raw"),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        ];
        Box::leak(templates.into_boxed_slice())
    }

    /// The plugin's start: the decoder, ranked above VA-API's.
    fn init(plugin: &gst::Plugin) -> Result<(), glib::BoolError> {
        gst::Element::register(
            Some(plugin),
            "vatestav1dec",
            gst::Rank::PRIMARY + 1,
            MainDecoder::static_type(),
        )
    }

    gst::plugin_define!(
        va,
        "a card's decoders, as a test offers them",
        init,
        "1.0",
        "Apache 2.0",
        "atomos",
        "atomos",
        "https://atomos.invalid"
    );
}

/// Registers the card's plugin under the VA plugin's name, once.
fn the_card_s_plugin() {
    static REGISTERED: std::sync::Once = std::sync::Once::new();
    REGISTERED.call_once(|| {
        gst::init().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        card::plugin_register_static()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    });
}

/// Verifies: R22.18. Technique: decision-table. Oracle: specification.
#[test]
fn the_card_s_decoder_is_made_where_it_takes_the_profile_and_atomos_s_where_it_does_not() {
    the_card_s_plugin();
    // As `av1parse` says a stream a temporal unit at a time: the card takes
    // it a frame at a time, which the parser turns it into.
    let main = decoder(&caps(
        "video/x-av1, stream-format=(string)obu-stream, alignment=(string)tu, profile=(string)main",
    ))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(main.kind, Kind::Hardware);
    assert_eq!(
        main.element
            .factory()
            .map(|factory| factory.name().to_string())
            .as_deref(),
        Some("vatestav1dec")
    );
    let high = decoder(&caps("video/x-av1, profile=(string)high"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(high.kind, Kind::Software);
    assert_eq!(
        high.element
            .factory()
            .map(|factory| factory.name().to_string())
            .as_deref(),
        Some(SOFTWARE)
    );
    // A monochrome stream of 10 bits goes to the card, which takes it.
    let monochrome = decoder(&caps(
        "video/x-av1, profile=(string)main, chroma-format=(string)4:0:0, bit-depth-luma=(uint)10",
    ))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(monochrome.kind, Kind::Hardware);
}
