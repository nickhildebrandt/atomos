// SPDX-License-Identifier: GPL-3.0-or-later

//! The way a camera's frames take to the screen: the decoders and the
//! converters in the order they are tried, where a frame is held, how the
//! window is drawn, whether the processor works on the way, and the
//! journal's line for every way.

use atomos_camera_model::path::{CONVERTERS, Drawing, JPEG_DECODERS, Memory, Path, Shown, drawing};
use atomos_encoding::unit::Unit;
use proptest::prelude::*;

#[test]
fn the_graphics_processor_decodes_jpeg_before_the_processor() {
    assert_eq!(
        JPEG_DECODERS,
        [("vajpegdec", Unit::Graphics), ("jpegdec", Unit::Processor)]
    );
}

#[test]
fn the_graphics_processor_converts_through_va_api_before_gl() {
    let expected: [(&[&str], Unit); 2] = [
        (&["vapostproc"], Unit::Graphics),
        (&["glupload", "glcolorconvert"], Unit::Graphics),
    ];
    assert_eq!(CONVERTERS, expected);
}

#[test]
fn a_frame_is_held_in_a_dmabuf_only_where_all_of_it_is() {
    assert_eq!(Memory::of(true), Memory::Dmabuf);
    assert_eq!(Memory::of(false), Memory::System);
}

/// Decision table: Cairo draws with the processor whatever the compositor
/// takes; a GPU renderer draws on the graphics processor only where the
/// compositor takes DMA-BUFs.
#[test]
fn the_window_is_drawn_by_the_graphics_processor_only_off_cairo_and_with_dmabuf() {
    assert_eq!(drawing(true, true), Drawing::Cairo);
    assert_eq!(drawing(true, false), Drawing::Cairo);
    assert_eq!(drawing(false, true), Drawing::Graphics);
    assert_eq!(drawing(false, false), Drawing::Software);
}

#[test]
fn a_shown_frame_names_its_format() {
    for shown in [
        Shown::Dmabuf("NV12".to_owned()),
        Shown::Texture("NV12".to_owned()),
        Shown::System("NV12".to_owned()),
    ] {
        assert_eq!(shown.format(), "NV12");
    }
}

/// A way from a camera that sends `sent`.
fn way(
    sent: &str,
    decoder: Option<Unit>,
    fed: Memory,
    converter: Option<Unit>,
    shown: Shown,
    drawing: Drawing,
) -> Path {
    Path {
        sent: sent.to_owned(),
        decoder,
        fed,
        converter,
        shown,
        drawing,
    }
}

/// Equivalence classes of the way, one row each: a DMA-BUF GTK imports, one
/// the graphics processor converts first, system memory GL uploads and
/// converts, a DMA-BUF the processor converts, shared memory under a
/// compositor without DMA-BUFs, the graphics processor's JPEG under Cairo,
/// and the processor's JPEG converted by the processor.
#[test]
fn every_way_is_said_with_the_reason_it_is_not_a_better_one() {
    let dmabuf = |format: &str| Shown::Dmabuf(format.to_owned());
    let system = |format: &str| Shown::System(format.to_owned());
    let table = [
        (
            way(
                "YUY2",
                None,
                Memory::Dmabuf,
                None,
                dmabuf("YUYV"),
                Drawing::Graphics,
            ),
            false,
            "the viewfinder's frames: YUY2 from the camera as DMA-BUFs, handed to GTK as DMA-BUF YUYV, not copied by the processor",
        ),
        (
            way(
                "YUY2",
                None,
                Memory::Dmabuf,
                Some(Unit::Graphics),
                dmabuf("NV12"),
                Drawing::Graphics,
            ),
            false,
            "the viewfinder's frames: YUY2 from the camera as DMA-BUFs, converted to NV12 by the graphics processor, handed to GTK as DMA-BUF NV12, not copied by the processor",
        ),
        (
            way(
                "I420",
                None,
                Memory::System,
                Some(Unit::Graphics),
                Shown::Texture("RGBA".to_owned()),
                Drawing::Graphics,
            ),
            true,
            "the viewfinder's frames: I420 from the camera as system memory, uploaded to the graphics processor from system memory, converted to RGBA by the graphics processor, handed to GTK as the graphics processor's texture in RGBA",
        ),
        (
            way(
                "YUY2",
                None,
                Memory::Dmabuf,
                Some(Unit::Processor),
                system("BGRx"),
                Drawing::Graphics,
            ),
            true,
            "the viewfinder's frames: YUY2 from the camera as DMA-BUFs, converted to BGRx by the processor, uploaded by GTK from system memory in BGRx: GTK takes no DMA-BUF in the format they are in",
        ),
        (
            way(
                "BGRx",
                None,
                Memory::System,
                None,
                system("BGRx"),
                Drawing::Software,
            ),
            true,
            "the viewfinder's frames: BGRx from the camera as system memory, uploaded by GTK from system memory in BGRx: the camera hands over no DMA-BUF; the compositor takes no DMA-BUF: Mesa draws the window with the processor",
        ),
        (
            way(
                "JPEG",
                Some(Unit::Graphics),
                Memory::Dmabuf,
                None,
                dmabuf("NV12"),
                Drawing::Cairo,
            ),
            true,
            "the viewfinder's frames: JPEG from the camera, decoded by the graphics processor into DMA-BUFs, handed to GTK as DMA-BUF NV12; GTK draws the window with the processor: its renderer is Cairo",
        ),
        (
            way(
                "JPEG",
                Some(Unit::Processor),
                Memory::System,
                Some(Unit::Processor),
                system("BGRx"),
                Drawing::Graphics,
            ),
            true,
            "the viewfinder's frames: JPEG from the camera, decoded by the processor into system memory, converted to BGRx by the processor, uploaded by GTK from system memory in BGRx: the decoder hands over no DMA-BUF",
        ),
    ];
    for (path, processor, said) in table {
        assert_eq!(path.uses_processor(), processor, "{path:?}");
        assert_eq!(path.said(), said);
        assert_eq!(path.to_string(), said);
    }
}

/// Any way: any format sent, any decoder and converter or none, any
/// memory, any kind of frame shown, any drawing.
fn any_way() -> impl Strategy<Value = Path> {
    let unit = || {
        prop_oneof![
            Just(None),
            Just(Some(Unit::Graphics)),
            Just(Some(Unit::Processor))
        ]
    };
    let memory = prop_oneof![Just(Memory::Dmabuf), Just(Memory::System)];
    let shown = prop_oneof![
        "[A-Z0-9]{4}".prop_map(Shown::Dmabuf),
        "[A-Za-z0-9]{3,8}".prop_map(Shown::Texture),
        "[A-Za-z0-9]{3,8}".prop_map(Shown::System),
    ];
    let drawn = prop_oneof![
        Just(Drawing::Graphics),
        Just(Drawing::Cairo),
        Just(Drawing::Software)
    ];
    ("[A-Za-z0-9]{3,8}", unit(), memory, unit(), shown, drawn).prop_map(
        |(sent, decoder, fed, converter, shown, drawing)| Path {
            sent,
            decoder,
            fed,
            converter,
            shown,
            drawing,
        },
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// The processor works on the way exactly where it decodes, converts,
    /// holds the frames in system memory, is handed them by GTK's upload,
    /// or draws the window; the line names what was sent, every step taken,
    /// and says the processor copies nothing exactly where it does not
    /// work on the way.
    #[test]
    fn the_processor_is_said_exactly_where_it_works(path in any_way()) {
        let on_graphics = matches!(path.shown, Shown::Dmabuf(_) | Shown::Texture(_));
        let processor = path.decoder == Some(Unit::Processor)
            || path.converter == Some(Unit::Processor)
            || path.fed == Memory::System
            || !on_graphics
            || path.drawing != Drawing::Graphics;
        prop_assert_eq!(path.uses_processor(), processor);
        let said = path.said();
        let sent = format!("the viewfinder's frames: {} from the camera", path.sent);
        prop_assert!(said.starts_with(&sent), "{}", said);
        prop_assert_eq!(said.ends_with(", not copied by the processor"), !processor, "{}", said);
        let converted = format!("converted to {} by", path.shown.format());
        prop_assert_eq!(said.contains(&converted), path.converter.is_some(), "{}", said);
        let uploaded = path.fed == Memory::System && on_graphics;
        prop_assert_eq!(
            said.contains("uploaded to the graphics processor from system memory"),
            uploaded,
            "{}",
            said
        );
        prop_assert_eq!(said.contains("its renderer is Cairo"), path.drawing == Drawing::Cairo);
        prop_assert_eq!(
            said.contains("the compositor takes no DMA-BUF"),
            path.drawing == Drawing::Software
        );
    }
}
