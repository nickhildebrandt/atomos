// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The viewfinder's element of its own: a camera's DMA-BUF frames presented
//! to GTK as what they are.
//!
//! `PipeWire` hands a camera's frames over as DMA-BUFs wherever the camera
//! can: its V4L2 plugin exports a USB camera's buffers (`VIDIOC_EXPBUF`)
//! and its libcamera plugin hands over libcamera's, both in the plain
//! (linear) layout. Neither names a DRM format modifier for them, so
//! `pipewiresrc` (`PipeWire` 1.4) describes them by system memory's caps
//! -- `video/x-raw, format=YUY2` -- and wraps each in `GStreamer`'s DMA-BUF
//! memory (`gstpipewiresrc.c`: the `DMA_DRM` caps only where the node
//! names a modifier, `gstpipewireformat.c`: the modifier a mandatory
//! property). `gtk4paintablesink` of Debian 13 (gst-plugins-rs 0.13.5)
//! imports a DMA-BUF only under `video/x-raw(memory:DMABuf),
//! format=DMA_DRM`, takes no YUV format from system memory on GTK 4.18,
//! and so had a USB camera's frames converted by the processor and copied
//! once more by GTK's upload (decision 0223's named departure from R22.17
//! and R22.18). gst-plugins-rs learned to import DMA-BUF memory under
//! system memory's caps in 0.14.2, which Debian 13 does not ship; no
//! element of `GStreamer`'s base set relabels caps.
//!
//! This element does, and nothing else: a pass-through base transform
//! whose buffers go on untouched. A frame in the plain layout is the same
//! bytes under both descriptions -- `YUY2` in system memory and `YUYV`
//! with the linear modifier are one layout -- so it offers downstream, for
//! every raw format that has a DRM fourcc ([`offered`]), the `DMA_DRM`
//! caps first and the system memory's after them; `GStreamer`'s
//! negotiation takes the first the viewfinder's sink accepts, which is the
//! DMA-BUF wherever GTK imports the format. Whether the frames are
//! DMA-BUFs at all only the first frame says -- `PipeWire` agrees the
//! buffers' kind with the camera after the caps, once for the stream --
//! so the element offers system memory's caps alone until a frame
//! arrives, negotiates once more as the first passes ([`held`]), and again
//! wherever a camera's buffers change their memory after it. A
//! camera that hands over shared memory -- `PipeWire`'s virtual one, the
//! window tests' -- keeps its caps.
//!
//! Upstream (GNOME Camera, `aperture/src/viewfinder.rs`) wraps the sink in
//! `glsinkbin` where GTK draws with OpenGL: an upload and a colour
//! conversion on the graphics processor, and a texture GTK composites
//! itself. A DMA-BUF given to GTK as it is needs neither, and is the only
//! frame `GtkGraphicsOffload` hands the compositor unchanged.

mod imp;

use atomos_camera_model::path::Memory;
use gstreamer::prelude::*;
use gstreamer::subclass::prelude::*;

/// The element's factory name, in the registry of this process alone.
pub const NAME: &str = "atomoscameradmadrm";

/// The caps feature of DMA-BUF memory (`GST_CAPS_FEATURE_MEMORY_DMABUF`).
pub const DMABUF: &str = "memory:DMABuf";

/// The memory type `GStreamer`'s DMA-BUF allocator gives its memory
/// (`GST_ALLOCATOR_DMABUF`).
const DMABUF_MEMORY: &str = "dmabuf";

/// The format a DMA-BUF's caps name in place of a raw one
/// (`GST_VIDEO_FORMAT_DMA_DRM`).
pub const DMA_DRM: &str = "DMA_DRM";

/// The field of `DMA_DRM` caps that names the DRM fourcc and modifier.
pub const DRM_FORMAT: &str = "drm-format";

glib::wrapper! {
    /// The element: a camera's frames passed on untouched, their caps
    /// those of a DMA-BUF wherever they are one.
    pub struct DmaDrm(ObjectSubclass<imp::DmaDrm>)
        @extends gstreamer_base::BaseTransform, gstreamer::Element, gstreamer::Object;
}

impl DmaDrm {
    /// A new element, not in a pipeline.
    #[must_use]
    pub fn new() -> Self {
        glib::Object::new()
    }

    /// Where the frames passed are held: nothing before the first.
    #[must_use]
    pub fn fed(&self) -> Option<Memory> {
        self.imp().fed()
    }
}

impl Default for DmaDrm {
    fn default() -> Self {
        Self::new()
    }
}

/// Registers the element in this process's registry, once; a pipeline
/// description then names it by [`NAME`].
///
/// # Errors
///
/// Where `GStreamer` refuses the registration.
pub fn register() -> Result<(), glib::BoolError> {
    gstreamer::Element::register(None, NAME, gstreamer::Rank::NONE, DmaDrm::static_type())
}

/// Where `buffer`'s frame is held: a DMA-BUF where every memory of it is
/// one.
#[must_use]
pub fn held(buffer: &gstreamer::BufferRef) -> Memory {
    Memory::of(
        buffer.n_memory() > 0
            && buffer
                .iter_memories()
                .all(|memory| memory.is_type(DMABUF_MEMORY)),
    )
}

/// Whether `features` are system memory's alone, the caps a raw frame of
/// the processor's has.
fn is_system(features: &gstreamer::CapsFeaturesRef) -> bool {
    !features.is_any()
        && features.size() == 1
        && features.contains(gstreamer::CAPS_FEATURE_MEMORY_SYSTEM_MEMORY)
}

/// Whether `structure` with `features` describes a DMA-BUF: `DMA_DRM` in
/// DMA-BUF memory.
fn is_labelled(structure: &gstreamer::StructureRef, features: &gstreamer::CapsFeaturesRef) -> bool {
    !features.is_any()
        && features.contains(DMABUF)
        && structure.get::<String>("format").ok().as_deref() == Some(DMA_DRM)
}

/// The DRM format of `caps` where they describe a DMA-BUF, as their first
/// structure names it: what a sink negotiated is fixed, one structure.
#[must_use]
pub fn drm_format(caps: &gstreamer::CapsRef) -> Option<String> {
    let (structure, features) = caps.iter_with_features().next()?;
    if is_labelled(structure, features) {
        structure.get::<String>(DRM_FORMAT).ok()
    } else {
        None
    }
}

/// The DRM fourcc, with the linear modifier, of the raw format `format`:
/// nothing for a format DRM does not name or that is no plain layout (a
/// tiled one, whose fourcc needs a modifier of its own).
#[must_use]
pub fn linear(format: &str) -> Option<String> {
    let format = gstreamer_video::VideoFormat::from_string(format);
    if format == gstreamer_video::VideoFormat::Unknown {
        return None;
    }
    let fourcc = gstreamer_video::dma_drm_fourcc_from_format(format).ok()?;
    Some(gstreamer_video::dma_drm_fourcc_to_string(fourcc, 0).to_string())
}

/// The raw format of the DRM format `drm` (a fourcc and its modifier, as
/// `DMA_DRM` caps write it): nothing for one that is not in the linear
/// layout.
#[must_use]
pub fn unlabelled(drm: &str) -> Option<String> {
    let (fourcc, modifier) = gstreamer_video::dma_drm_fourcc_from_str(drm).ok()?;
    if modifier != 0 {
        return None;
    }
    gstreamer_video::dma_drm_fourcc_to_format(fourcc)
        .ok()
        .map(|format| format.to_str().to_string())
}

/// The strings a field holds: one, or each of a list.
fn strings(structure: &gstreamer::StructureRef, field: &str) -> Option<Vec<String>> {
    if let Ok(one) = structure.get::<String>(field) {
        return Some(vec![one]);
    }
    structure.get::<gstreamer::List>(field).ok().map(|list| {
        list.iter()
            .filter_map(|value| value.get::<String>().ok())
            .collect()
    })
}

/// `structure` with `field` set to `values`: one string, or a list of
/// them.
fn with_strings(
    structure: &gstreamer::StructureRef,
    field: &str,
    values: &[String],
) -> gstreamer::Structure {
    let mut changed = structure.to_owned();
    if let [one] = values {
        changed.set(field, one.as_str());
    } else {
        changed.set(
            field,
            gstreamer::List::new(values.iter().map(String::as_str)),
        );
    }
    changed
}

/// The caps the element offers downstream for `caps` from upstream, the
/// frames held in `fed`: every structure as it is; and, before each raw
/// structure in system memory and only for DMA-BUF frames, the same
/// structure as a DMA-BUF of the linear DRM formats its raw formats are --
/// any where it names no format. A raw format DRM does not name has no
/// DMA-BUF structure.
#[must_use]
pub fn offered(caps: &gstreamer::CapsRef, fed: Option<Memory>) -> gstreamer::Caps {
    let mut offered = gstreamer::Caps::new_empty();
    let dmabuf = gstreamer::CapsFeatures::new([DMABUF]);
    for (structure, features) in caps.iter_with_features() {
        if fed == Some(Memory::Dmabuf) && is_system(features) && structure.name() == "video/x-raw" {
            let labelled = match strings(structure, "format") {
                None => {
                    let mut any = structure.to_owned();
                    any.set("format", DMA_DRM);
                    Some(any)
                }
                Some(formats) => {
                    let drm: Vec<String> =
                        formats.iter().filter_map(|format| linear(format)).collect();
                    (!drm.is_empty()).then(|| {
                        let mut labelled = with_strings(structure, DRM_FORMAT, &drm);
                        labelled.set("format", DMA_DRM);
                        labelled
                    })
                }
            };
            if let Some(labelled) = labelled {
                offered
                    .make_mut()
                    .append_structure_full(labelled, Some(dmabuf.clone()));
            }
        }
        offered
            .make_mut()
            .append_structure_full(structure.to_owned(), Some(features.to_owned()));
    }
    offered
}

/// The caps the element asks upstream for, for `caps` downstream takes:
/// every structure as it is; and, after each DMA-BUF structure, the raw
/// structure in system memory of the linear DRM formats it names -- any
/// where it names none. A DRM format with another modifier asks for
/// nothing more: only the DMA-BUF itself, passed on, is it.
#[must_use]
pub fn wanted(caps: &gstreamer::CapsRef) -> gstreamer::Caps {
    let mut wanted = gstreamer::Caps::new_empty();
    let system = gstreamer::CapsFeatures::new([gstreamer::CAPS_FEATURE_MEMORY_SYSTEM_MEMORY]);
    for (structure, features) in caps.iter_with_features() {
        wanted
            .make_mut()
            .append_structure_full(structure.to_owned(), Some(features.to_owned()));
        if !is_labelled(structure, features) {
            continue;
        }
        let mut plain = structure.to_owned();
        plain.remove_field(DRM_FORMAT);
        match strings(structure, DRM_FORMAT) {
            None => plain.remove_field("format"),
            Some(drm) => {
                let formats: Vec<String> = drm.iter().filter_map(|drm| unlabelled(drm)).collect();
                if formats.is_empty() {
                    continue;
                }
                plain = with_strings(&plain, "format", &formats);
            }
        }
        wanted
            .make_mut()
            .append_structure_full(plain, Some(system.clone()));
    }
    wanted
}

#[cfg(test)]
mod tests {
    use atomos_camera_model::path::Memory;
    use gstreamer::prelude::*;

    use super::{DmaDrm, drm_format, held, linear, offered, unlabelled, wanted};

    /// `GStreamer`, started.
    fn started() {
        atomos_gstreamer::start();
        if let Err(error) = atomos_gstreamer::started() {
            panic!("GStreamer does not start: {}", atomos_error::said(&error));
        }
    }

    /// The caps `written` in `GStreamer`'s own notation.
    fn caps(written: &str) -> gstreamer::Caps {
        started();
        written
            .parse()
            .unwrap_or_else(|error| panic!("{written} is no caps: {}", atomos_error::said(&error)))
    }

    #[test]
    fn a_raw_format_is_named_by_its_linear_drm_fourcc_and_back() {
        started();
        for (format, drm) in [
            ("YUY2", "YUYV"),
            ("NV12", "NV12"),
            ("I420", "YU12"),
            ("BGRx", "XR24"),
            ("RGB", "BG24"),
        ] {
            assert_eq!(linear(format).as_deref(), Some(drm), "{format}");
            assert_eq!(unlabelled(drm).as_deref(), Some(format), "{drm}");
        }
        // No such format, a format DRM does not name, a tiled one.
        for format in ["NOTAFORMAT", "v210", "NV12_4L4"] {
            assert_eq!(linear(format), None, "{format}");
        }
        // Another modifier than the linear one, and no fourcc at all.
        for drm in ["NV12:0x0100000000000002", "", "ZZZZ"] {
            assert_eq!(unlabelled(drm), None, "{drm}");
        }
    }

    #[test]
    fn dmabuf_frames_are_offered_as_a_dmabuf_first_and_as_system_memory_after() {
        let upstream = caps(
            "video/x-raw, format=(string)YUY2, width=(int)640, height=(int)480, framerate=(fraction)30/1",
        );
        assert_eq!(
            offered(&upstream, Some(Memory::Dmabuf)).to_string(),
            "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, width=(int)640, height=(int)480, framerate=(fraction)30/1, drm-format=(string)YUYV; \
             video/x-raw, format=(string)YUY2, width=(int)640, height=(int)480, framerate=(fraction)30/1"
        );
        // Before the first frame, and for frames in system memory, the
        // caps are system memory's alone.
        for fed in [None, Some(Memory::System)] {
            assert_eq!(offered(&upstream, fed), upstream, "{fed:?}");
        }
    }

    #[test]
    fn every_format_of_a_list_with_a_drm_fourcc_is_offered_and_any_where_none_is_named() {
        let listed = caps("video/x-raw, format=(string){ YUY2, v210, NV12 }, width=(int)64");
        assert_eq!(
            offered(&listed, Some(Memory::Dmabuf)).to_string(),
            "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, width=(int)64, drm-format=(string){ YUYV, NV12 }; \
             video/x-raw, format=(string){ YUY2, v210, NV12 }, width=(int)64"
        );
        assert_eq!(
            offered(&caps("video/x-raw, width=(int)64"), Some(Memory::Dmabuf)).to_string(),
            "video/x-raw(memory:DMABuf), width=(int)64, format=(string)DMA_DRM; video/x-raw, width=(int)64"
        );
        // Formats DRM does not name, another type, a DMA-BUF already, and
        // memory of another kind are passed as they are.
        for kept in [
            "video/x-raw, format=(string)v210",
            "image/jpeg, width=(int)64",
            "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, drm-format=(string)NV12:0x0100000000000002",
            "video/x-raw(memory:VAMemory), format=(string)NV12",
            "video/x-raw(ANY), format=(string)NV12",
        ] {
            assert_eq!(
                offered(&caps(kept), Some(Memory::Dmabuf)),
                caps(kept),
                "{kept}"
            );
        }
    }

    #[test]
    fn a_linear_dmabuf_downstream_takes_is_asked_for_as_system_memory_too() {
        assert_eq!(
            wanted(&caps(
                "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, drm-format=(string){ YUYV, NV12:0x0100000000000002, NV12 }, width=(int)64; \
                 video/x-raw, format=(string)BGRx"
            ))
            .to_string(),
            "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, drm-format=(string){ YUYV, NV12:0x0100000000000002, NV12 }, width=(int)64; \
             video/x-raw, format=(string){ YUY2, NV12 }, width=(int)64; \
             video/x-raw, format=(string)BGRx"
        );
        assert_eq!(
            wanted(&caps(
                "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, drm-format=(string)YUYV"
            ))
            .to_string(),
            "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, drm-format=(string)YUYV; video/x-raw, format=(string)YUY2"
        );
        assert_eq!(
            wanted(&caps(
                "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, width=(int)64"
            ))
            .to_string(),
            "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, width=(int)64; video/x-raw, width=(int)64",
            "a DMA-BUF of any format is any format in system memory"
        );
        // Only tiled formats: the DMA-BUF itself, nothing more.
        let tiled = caps(
            "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, drm-format=(string)NV12:0x0100000000000002",
        );
        assert_eq!(wanted(&tiled), tiled);
        let any = caps("video/x-raw(ANY)");
        assert_eq!(wanted(&any), any);
    }

    #[test]
    fn a_dmabuf_s_drm_format_is_read_from_the_caps_a_sink_negotiated() {
        assert_eq!(
            drm_format(&caps(
                "video/x-raw(memory:DMABuf), format=(string)DMA_DRM, drm-format=(string)YUYV"
            ))
            .as_deref(),
            Some("YUYV")
        );
        for other in [
            "video/x-raw, format=(string)BGRx",
            "video/x-raw(memory:DMABuf), format=(string)NV12",
        ] {
            assert_eq!(drm_format(&caps(other)), None, "{other}");
        }
        assert_eq!(drm_format(&gstreamer::Caps::new_empty()), None);
    }

    #[test]
    fn a_frame_in_system_memory_or_of_no_memory_is_no_dmabuf() {
        started();
        let frame = gstreamer::Buffer::with_size(16)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(held(&frame), Memory::System);
        assert_eq!(held(&gstreamer::Buffer::new()), Memory::System);
    }

    /// The caps the element's downstream neighbour received, once `frames`
    /// frames in `format` from system memory passed it towards a sink that
    /// takes a DMA-BUF of `drm` and system memory of any format.
    fn negotiated(format: &str, drm: &str) -> (gstreamer::Caps, DmaDrm) {
        started();
        super::register().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let description = format!(
            "videotestsrc num-buffers=3 ! video/x-raw,format={format},width=64,height=48 ! {name} name=labelled \
             ! capsfilter caps=\"video/x-raw(memory:DMABuf),format=DMA_DRM,drm-format={drm}; video/x-raw\" \
             ! fakesink name=sink",
            name = super::NAME
        );
        let pipeline = gstreamer::parse::launch(&description)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .downcast::<gstreamer::Pipeline>()
            .unwrap_or_else(|_| panic!("a launch line of elements is a pipeline"));
        pipeline
            .set_state(gstreamer::State::Playing)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let ended = pipeline.bus().and_then(|bus| {
            bus.timed_pop_filtered(
                gstreamer::ClockTime::from_seconds(30),
                &[gstreamer::MessageType::Eos, gstreamer::MessageType::Error],
            )
        });
        assert!(
            matches!(
                ended.as_ref().map(|message| message.view()),
                Some(gstreamer::MessageView::Eos(_))
            ),
            "{ended:?}"
        );
        let caps = pipeline
            .by_name("sink")
            .and_then(|sink| sink.static_pad("sink"))
            .and_then(|pad| pad.current_caps())
            .unwrap_or_else(|| panic!("the sink negotiated nothing"));
        let labelled = pipeline
            .by_name("labelled")
            .and_then(|element| element.downcast::<DmaDrm>().ok())
            .unwrap_or_else(|| panic!("no element of the program's own"));
        let _ = pipeline.set_state(gstreamer::State::Null);
        (caps, labelled)
    }

    #[test]
    fn frames_in_system_memory_keep_their_caps_where_a_dmabuf_is_taken_too() {
        let (caps, labelled) = negotiated("YUY2", "YUYV");
        assert_eq!(
            caps.to_string(),
            "video/x-raw, format=(string)YUY2, width=(int)64, height=(int)48, framerate=(fraction)30/1, \
             multiview-mode=(string)mono, pixel-aspect-ratio=(fraction)1/1, interlace-mode=(string)progressive"
        );
        assert_eq!(labelled.fed(), Some(Memory::System));
        assert_eq!(
            DmaDrm::default().fed(),
            None,
            "a new element has passed no frame"
        );
    }
}
