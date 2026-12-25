// SPDX-License-Identifier: GPL-3.0-or-later

//! Decoders of JPEG of the tests' own, standing in for a graphics
//! processor's that fails the camera in each way a VA driver can: one that
//! takes the camera's caps and fails at its first frame ([`NAME`]), one
//! that refuses the camera's caps as they arrive ([`REFUSING`]), one that
//! does not open ([`UNOPENED`]). Each is a type of its own: `GStreamer`
//! keeps one factory per type, so a type registered under several names
//! would be the first name's.

use gstreamer::prelude::*;

/// The factory of the decoder that fails at its first frame.
pub(crate) const NAME: &str = "atomostestfailingjpegdec";

/// The factory of the decoder that refuses the camera's caps: its
/// template takes any JPEG, its driver none.
pub(crate) const REFUSING: &str = "atomostestrefusingjpegdec";

/// The factory of the decoder that does not open: it says its failure and
/// refuses to leave its first state.
pub(crate) const UNOPENED: &str = "atomostestunopenedjpegdec";

/// How a decoder of the tests' fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fails {
    /// At its first frame, as a stream error.
    AtItsFirstFrame,
    /// It refuses the camera's caps.
    TheCaps,
    /// It does not open.
    ToOpen,
}

/// A decoder of the tests' in `$module`, of the type `$type_name`, failing
/// as `$fails` says.
macro_rules! decoder {
    ($module:ident, $type_name:literal, $fails:expr) => {
        mod $module {
            glib::wrapper! {
                /// The decoder.
                pub(crate) struct Decoder(ObjectSubclass<imp::Decoder>)
                    @extends gstreamer_base::BaseTransform, gstreamer::Element, gstreamer::Object;
            }

            mod imp {
                use std::sync::LazyLock;

                use gstreamer::prelude::*;
                use gstreamer::subclass::prelude::*;
                use gstreamer_base::subclass::prelude::*;

                use super::super::Fails;

                /// How the decoder fails.
                const FAILS: Fails = $fails;

                /// The decoder's subclass.
                #[derive(Debug, Default)]
                pub(crate) struct Decoder;

                #[glib::object_subclass]
                impl ObjectSubclass for Decoder {
                    const NAME: &'static str = $type_name;
                    type Type = super::Decoder;
                    type ParentType = gstreamer_base::BaseTransform;
                }

                impl ObjectImpl for Decoder {}

                impl GstObjectImpl for Decoder {}

                impl ElementImpl for Decoder {
                    fn change_state(
                        &self,
                        transition: gstreamer::StateChange,
                    ) -> Result<gstreamer::StateChangeSuccess, gstreamer::StateChangeError>
                    {
                        if transition == gstreamer::StateChange::NullToReady
                            && FAILS == Fails::ToOpen
                        {
                            let element = self.obj();
                            let _ = element.post_message(
                                gstreamer::message::Error::builder(
                                    gstreamer::LibraryError::Init,
                                    "the tests' decoder does not open",
                                )
                                .src(&*element)
                                .build(),
                            );
                            return Err(gstreamer::StateChangeError);
                        }
                        self.parent_change_state(transition)
                    }

                    fn metadata() -> Option<&'static gstreamer::subclass::ElementMetadata> {
                        static METADATA: LazyLock<gstreamer::subclass::ElementMetadata> =
                            LazyLock::new(|| {
                                gstreamer::subclass::ElementMetadata::new(
                                    "A failing JPEG decoder",
                                    "Codec/Decoder/Video",
                                    "Takes JPEG and fails the camera",
                                    "atomos",
                                )
                            });
                        Some(&METADATA)
                    }

                    fn pad_templates() -> &'static [gstreamer::PadTemplate] {
                        static TEMPLATES: LazyLock<Vec<gstreamer::PadTemplate>> =
                            LazyLock::new(|| {
                                [
                                    ("sink", gstreamer::PadDirection::Sink, "image/jpeg"),
                                    ("src", gstreamer::PadDirection::Src, "video/x-raw"),
                                ]
                                .into_iter()
                                .map(|(name, direction, media)| {
                                    gstreamer::PadTemplate::new(
                                        name,
                                        direction,
                                        gstreamer::PadPresence::Always,
                                        &gstreamer::Caps::new_empty_simple(media),
                                    )
                                    .unwrap_or_else(|error| {
                                        panic!("{}", atomos_error::said(&error))
                                    })
                                })
                                .collect()
                            });
                        TEMPLATES.as_ref()
                    }
                }

                impl BaseTransformImpl for Decoder {
                    const MODE: gstreamer_base::subclass::BaseTransformMode =
                        gstreamer_base::subclass::BaseTransformMode::NeverInPlace;
                    const PASSTHROUGH_ON_SAME_CAPS: bool = false;
                    const TRANSFORM_IP_ON_PASSTHROUGH: bool = false;

                    fn transform_caps(
                        &self,
                        direction: gstreamer::PadDirection,
                        caps: &gstreamer::Caps,
                        filter: Option<&gstreamer::Caps>,
                    ) -> Option<gstreamer::Caps> {
                        // A frame of the camera's size in I420, as a
                        // decoder would hand on.
                        let other = if direction == gstreamer::PadDirection::Sink {
                            let mut raw = caps.clone();
                            for structure in raw.make_mut().iter_mut() {
                                structure.set_name("video/x-raw");
                                structure.set("format", "I420");
                            }
                            raw
                        } else {
                            gstreamer::Caps::new_empty_simple("image/jpeg")
                        };
                        Some(filter.map_or(other.clone(), |filter| {
                            filter.intersect_with_mode(&other, gstreamer::CapsIntersectMode::First)
                        }))
                    }

                    fn accept_caps(
                        &self,
                        direction: gstreamer::PadDirection,
                        caps: &gstreamer::Caps,
                    ) -> bool {
                        FAILS != Fails::TheCaps && self.parent_accept_caps(direction, caps)
                    }

                    fn submit_input_buffer(
                        &self,
                        _is_discont: bool,
                        _inbuf: gstreamer::Buffer,
                    ) -> Result<gstreamer::FlowSuccess, gstreamer::FlowError> {
                        let element = self.obj();
                        let _ = element.post_message(
                            gstreamer::message::Error::builder(
                                gstreamer::StreamError::Decode,
                                "the tests' decoder decodes no frame",
                            )
                            .src(&*element)
                            .build(),
                        );
                        Err(gstreamer::FlowError::Error)
                    }
                }
            }
        }
    };
}

decoder!(failing, "AtomosTestFailingJpegDec", Fails::AtItsFirstFrame);
decoder!(refusing, "AtomosTestRefusingJpegDec", Fails::TheCaps);
decoder!(unopened, "AtomosTestUnopenedJpegDec", Fails::ToOpen);

/// Registers the decoders, once a process, `GStreamer` started.
pub(crate) fn registered() {
    atomos_gstreamer::start();
    atomos_gstreamer::started()
        .unwrap_or_else(|error| panic!("GStreamer: {}", atomos_error::said(&error)));
    for (name, type_) in [
        (NAME, failing::Decoder::static_type()),
        (REFUSING, refusing::Decoder::static_type()),
        (UNOPENED, unopened::Decoder::static_type()),
    ] {
        if gstreamer::ElementFactory::find(name).is_none() {
            gstreamer::Element::register(None, name, gstreamer::Rank::NONE, type_).unwrap_or_else(
                |error| panic!("the tests' decoder: {}", atomos_error::said(&error)),
            );
        }
    }
}
