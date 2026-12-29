// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The element's subclass: a pass-through base transform whose caps are
//! [`super::offered`] downstream and [`super::wanted`] upstream, and which
//! negotiates once more as its first frame tells where frames are held.

use std::sync::{LazyLock, Mutex, PoisonError};

use atomos_camera_model::path::Memory;
use gstreamer::prelude::*;
use gstreamer::subclass::prelude::*;
use gstreamer_base::prelude::*;
use gstreamer_base::subclass::prelude::*;

/// The element's subclass.
#[derive(Debug, Default)]
pub struct DmaDrm {
    /// Where the frames passed are held: nothing before the first.
    fed: Mutex<Option<Memory>>,
}

impl DmaDrm {
    /// Where the frames passed are held.
    pub(super) fn fed(&self) -> Option<Memory> {
        *self.fed.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[glib::object_subclass]
impl ObjectSubclass for DmaDrm {
    const NAME: &'static str = "AtomosCameraDmaDrm";
    type Type = super::DmaDrm;
    type ParentType = gstreamer_base::BaseTransform;
}

impl ObjectImpl for DmaDrm {
    fn constructed(&self) {
        self.parent_constructed();
        // Buffers go on as they came, whatever the caps on either side.
        self.obj().set_passthrough(true);
    }
}

impl GstObjectImpl for DmaDrm {}

impl ElementImpl for DmaDrm {
    fn metadata() -> Option<&'static gstreamer::subclass::ElementMetadata> {
        static METADATA: LazyLock<gstreamer::subclass::ElementMetadata> = LazyLock::new(|| {
            gstreamer::subclass::ElementMetadata::new(
                "The Camera's DMA-BUF caps",
                "Filter/Video",
                "Presents a camera's linear DMA-BUF frames, which PipeWire labels as system memory, as DMA_DRM",
                "atomos",
            )
        });
        Some(&METADATA)
    }

    fn pad_templates() -> &'static [gstreamer::PadTemplate] {
        static TEMPLATES: LazyLock<Vec<gstreamer::PadTemplate>> = LazyLock::new(|| {
            let mut caps = gstreamer::Caps::new_empty();
            caps.make_mut().append_structure_full(
                gstreamer::Structure::new_empty("video/x-raw"),
                Some(gstreamer::CapsFeatures::new_any()),
            );
            [gstreamer::PadDirection::Sink, gstreamer::PadDirection::Src]
                .into_iter()
                .filter_map(|direction| {
                    let name = if direction == gstreamer::PadDirection::Sink {
                        "sink"
                    } else {
                        "src"
                    };
                    gstreamer::PadTemplate::new(
                        name,
                        direction,
                        gstreamer::PadPresence::Always,
                        &caps,
                    )
                    .ok()
                })
                .collect()
        });
        TEMPLATES.as_ref()
    }
}

impl BaseTransformImpl for DmaDrm {
    const MODE: gstreamer_base::subclass::BaseTransformMode =
        gstreamer_base::subclass::BaseTransformMode::AlwaysInPlace;
    const PASSTHROUGH_ON_SAME_CAPS: bool = false;
    const TRANSFORM_IP_ON_PASSTHROUGH: bool = false;

    fn transform_caps(
        &self,
        direction: gstreamer::PadDirection,
        caps: &gstreamer::Caps,
        filter: Option<&gstreamer::Caps>,
    ) -> Option<gstreamer::Caps> {
        let other = if direction == gstreamer::PadDirection::Sink {
            super::offered(caps, self.fed())
        } else {
            super::wanted(caps)
        };
        Some(filter.map_or(other.clone(), |filter| {
            filter.intersect_with_mode(&other, gstreamer::CapsIntersectMode::First)
        }))
    }

    fn submit_input_buffer(
        &self,
        is_discont: bool,
        inbuf: gstreamer::Buffer,
    ) -> Result<gstreamer::FlowSuccess, gstreamer::FlowError> {
        let held = super::held(&inbuf);
        let changed = self
            .fed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(held)
            != Some(held);
        // The base transform negotiates again before it passes this buffer
        // on, where its source pad is marked: the offer follows where the
        // frames are held -- from the first, and again where a camera's
        // buffers change their memory.
        if changed {
            self.obj().src_pad().mark_reconfigure();
        }
        self.parent_submit_input_buffer(is_discont, inbuf)
    }
}
