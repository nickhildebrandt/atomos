// SPDX-License-Identifier: Apache-2.0

//! A client's DMA-BUFs imported and drawn, on the surfaceless display.
//!
//! The buffers are made as a client without a GPU makes them: a memfd's
//! pages shared as a DMA-BUF by `/dev/udmabuf`. Mesa's software rasteriser
//! imports them where they lie, as a GPU's driver imports its own. The
//! oracles are the DRM format definitions (`drm_fourcc.h`: the bytes of
//! each format, an X channel unused), `EGL_EXT_image_dma_buf_import`'s
//! sharing semantics (the texture is the buffer's own storage, so what the
//! client writes later is what is drawn), `zwp_linux_buffer_params_v1`'s
//! `y_invert`, and ITU-R BT.601's narrow-range YUV, the colour space an
//! image of YUV is sampled in where none is named.

mod common;

use std::fs::File;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::FileExt as _;

use atomos_graphics::{
    Colour, Dmabuf, DmabufPlane, Error, IMPLICIT_MODIFIER, Importer, Misplaced, Offscreen, Rect,
    Renderer, Size,
};
use atomos_syscall::fs::{MemfdFlags, SealFlags};

use common::{pixel, renderer};

/// A client's buffer as udmabuf makes it: the memfd it writes into, and the
/// DMA-BUF of its pages it hands over.
struct Shared {
    memory: File,
    buffer: OwnedFd,
}

/// A buffer of `bytes`, written at the start of whole pages.
#[expect(
    clippy::disallowed_methods,
    reason = "udmabuf takes a memory file sealed against shrinking and refuses one sealed against writing (drivers/dma-buf/udmabuf.c)"
)]
fn shared(bytes: &[u8]) -> Shared {
    let pages = u64::try_from(bytes.len().div_ceil(4096).max(1) * 4096).expect("a size");
    let memory = File::from(
        atomos_syscall::fs::memfd_create("client", MemfdFlags::ALLOW_SEALING).expect("a memfd"),
    );
    memory.set_len(pages).expect("its pages");
    memory.write_all_at(bytes, 0).expect("written");
    atomos_syscall::fs::fcntl_add_seals(&memory, SealFlags::SHRINK).expect("sealed");
    let device = File::options()
        .read(true)
        .write(true)
        .open("/dev/udmabuf")
        .expect("/dev/udmabuf, which the test machines have");
    let buffer =
        atomos_syscall::dmabuf::udmabuf_create(&device, &memory, 0, pages).expect("a DMA-BUF");
    Shared { memory, buffer }
}

fn fourcc(code: [u8; 4]) -> u32 {
    u32::from_le_bytes(code)
}

/// `buffer` imported as a buffer of `size` in `format`, linear, one plane
/// `stride` bytes a row.
fn import(
    importer: &Importer,
    buffer: &OwnedFd,
    format: u32,
    size: Size,
    stride: u32,
    y_inverted: bool,
) -> Result<atomos_graphics::Texture, Error> {
    let planes = [DmabufPlane {
        fd: buffer.as_fd(),
        offset: 0,
        stride,
    }];
    importer.import(&Dmabuf {
        size,
        fourcc: format,
        modifier: 0,
        planes: &planes,
        y_inverted,
    })
}

/// `texture` drawn whole over an output of its size, cleared black first,
/// and what was drawn read back.
fn drawn(renderer: &mut Renderer, texture: &atomos_graphics::Texture) -> Vec<u8> {
    let size = texture.size();
    let mut output: Offscreen = renderer.offscreen(size).expect("an output");
    let whole = [Rect::of(size)];
    let mut frame = renderer.frame(&mut output).expect("a frame");
    frame.clear(Colour::BLACK, &whole);
    frame.draw(texture, Rect::of(size), Rect::of(size), 1.0, &whole);
    frame.finish().expect("the frame");
    renderer.read(&output, Rect::of(size)).expect("the pixels")
}

const RED: [u8; 4] = [255, 0, 0, 255];
const GREEN: [u8; 4] = [0, 255, 0, 255];
const BLUE: [u8; 4] = [0, 0, 255, 255];

const TWO_BY_ONE: Size = Size {
    width: 2,
    height: 1,
};

#[test]
fn the_display_imports_linear_argb_and_has_no_drm_node_of_its_own() {
    let renderer = renderer();
    let importer = renderer.importer().expect("an importer");
    let linear_argb = importer
        .formats()
        .iter()
        .find(|format| format.fourcc == fourcc(*b"AR24") && format.modifier == 0)
        .expect("ARGB8888, linear");
    assert!(!linear_argb.external_only);
    assert_eq!(importer.device(), None, "the surfaceless display");
}

#[test]
fn each_format_s_bytes_are_drawn_as_drm_fourcc_defines_them() {
    let mut renderer = renderer();
    let importer = renderer.importer().expect("an importer");
    // Red then green: ARGB8888 is a little-endian word, bytes B G R A; its
    // X kin leaves the fourth byte unused, which an opaque sample ignores
    // whatever it holds; ABGR8888 is bytes R G B A.
    for (format, bytes) in [
        (b"AR24", [0, 0, 255, 255, 0, 255, 0, 255]),
        (b"XR24", [0, 0, 255, 7, 0, 255, 0, 0]),
        (b"AB24", [255, 0, 0, 255, 0, 255, 0, 255]),
        (b"XB24", [255, 0, 0, 9, 0, 255, 0, 3]),
    ] {
        let client = shared(&bytes);
        let texture = import(
            &importer,
            &client.buffer,
            fourcc(*format),
            TWO_BY_ONE,
            8,
            false,
        )
        .expect("imported");
        assert_eq!((texture.size(), texture.format()), (TWO_BY_ONE, None));
        let pixels = drawn(&mut renderer, &texture);
        assert_eq!(
            [pixel(&pixels, 2, 0, 0), pixel(&pixels, 2, 1, 0)],
            [RED, GREEN],
            "{}",
            String::from_utf8_lossy(format)
        );
    }
}

#[test]
fn what_the_client_writes_after_the_import_is_what_is_drawn_no_copy_is_made() {
    let mut renderer = renderer();
    let importer = renderer.importer().expect("an importer");
    let client = shared(&[0, 0, 255, 255, 0, 0, 255, 255]);
    let texture = import(
        &importer,
        &client.buffer,
        fourcc(*b"AR24"),
        TWO_BY_ONE,
        8,
        false,
    )
    .expect("imported");
    assert_eq!(pixel(&drawn(&mut renderer, &texture), 2, 1, 0), RED);
    // The client draws its next frame into the same buffer: blue, where the
    // second pixel was red. Nothing is imported or uploaded again.
    client
        .memory
        .write_all_at(&[255, 0, 0, 255], 4)
        .expect("written");
    assert_eq!(pixel(&drawn(&mut renderer, &texture), 2, 1, 0), BLUE);
}

#[test]
fn a_y_inverted_buffer_is_drawn_with_its_last_row_on_top() {
    let mut renderer = renderer();
    let importer = renderer.importer().expect("an importer");
    let size = Size {
        width: 1,
        height: 2,
    };
    // Its first row red, its second green: y_invert means the first row is
    // the image's bottom.
    let client = shared(&[0, 0, 255, 255, 0, 255, 0, 255]);
    for (y_inverted, top, bottom) in [(false, RED, GREEN), (true, GREEN, RED)] {
        let texture = import(
            &importer,
            &client.buffer,
            fourcc(*b"AR24"),
            size,
            4,
            y_inverted,
        )
        .expect("imported");
        let pixels = drawn(&mut renderer, &texture);
        assert_eq!(
            [pixel(&pixels, 1, 0, 0), pixel(&pixels, 1, 0, 1)],
            [top, bottom],
            "y_inverted {y_inverted}"
        );
    }
}

#[test]
fn a_yuv_buffer_is_sampled_externally_as_bt_601_narrow_range() {
    let mut renderer = renderer();
    let importer = renderer.importer().expect("an importer");
    let yuyv = fourcc(*b"YUYV");
    let format = importer
        .formats()
        .iter()
        .find(|format| format.fourcc == yuyv && format.modifier == 0)
        .expect("YUYV, linear");
    assert!(format.external_only, "only the driver samples YUV");
    // Two pixels of one colour: Y0 U Y1 V. BT.601 narrow range, with
    // Y' = 16 + 219 Y, Cb = 128 + 224 (B' - Y) / 1.772 and
    // Cr = 128 + 224 (R' - Y) / 1.402: red is 81, 90, 240.
    let client = shared(&[81, 90, 81, 240]);
    let texture = import(&importer, &client.buffer, yuyv, TWO_BY_ONE, 4, false).expect("imported");
    let pixels = drawn(&mut renderer, &texture);
    for x in 0..2 {
        let [red, green, blue, alpha] = pixel(&pixels, 2, x, 0);
        assert!(
            red >= 250 && green <= 4 && blue <= 4 && alpha == 255,
            "{:?} at {x}",
            [red, green, blue, alpha]
        );
    }
}

#[test]
fn what_cannot_be_imported_is_refused_before_egl_is_asked() {
    let renderer = renderer();
    let importer = renderer.importer().expect("an importer");
    let client = shared(&[0; 8]);
    let plane = DmabufPlane {
        fd: client.buffer.as_fd(),
        offset: 0,
        stride: 8,
    };
    let refused = |planes: &[DmabufPlane<'_>], size, format, modifier| {
        importer
            .import(&Dmabuf {
                size,
                fourcc: format,
                modifier,
                planes,
                y_inverted: false,
            })
            .expect_err("refused")
    };
    let argb = fourcc(*b"AR24");
    assert!(matches!(
        refused(&[], TWO_BY_ONE, argb, 0),
        Error::Planes { count: 0 }
    ));
    assert!(matches!(
        refused(&[plane; 5], TWO_BY_ONE, argb, 0),
        Error::Planes { count: 5 }
    ));
    let empty = Size {
        width: 0,
        height: 1,
    };
    assert!(matches!(
        refused(&[plane], empty, argb, 0),
        Error::Empty { .. }
    ));
    let side = renderer.maximum_texture() + 1;
    let huge = Size {
        width: side,
        height: 1,
    };
    assert!(matches!(
        refused(&[plane], huge, argb, 0),
        Error::TooLarge { .. }
    ));
    // No format of that code; and ARGB8888 in a tiled layout the software
    // rasteriser does not read (I915_FORMAT_MOD_X_TILED).
    assert!(matches!(
        refused(&[plane], TWO_BY_ONE, fourcc(*b"ZZ99"), 0),
        Error::Unimported { .. }
    ));
    assert!(matches!(
        refused(&[plane], TWO_BY_ONE, argb, 0x0100_0000_0000_0001),
        Error::Unimported {
            modifier: 0x0100_0000_0000_0001,
            ..
        }
    ));
    // The software display names a modifier -- linear -- for each format it
    // imports, so the implicit one, which no format here is listed with, is
    // refused before EGL.
    assert!(
        importer
            .formats()
            .iter()
            .all(|format| format.modifier != IMPLICIT_MODIFIER)
    );
    assert!(matches!(
        refused(&[plane], TWO_BY_ONE, argb, IMPLICIT_MODIFIER),
        Error::Unimported {
            modifier: IMPLICIT_MODIFIER,
            ..
        }
    ));
}

#[test]
fn a_descriptor_that_is_no_dmabuf_or_too_short_is_refused_before_egl() {
    // Mesa's software rasteriser would take each of these, and read the
    // memory it maps as far as the planes say.
    let renderer = renderer();
    let importer = renderer.importer().expect("an importer");
    let argb = fourcc(*b"AR24");
    // A memfd is a file of tmpfs, not a DMA-BUF.
    let client = shared(&[0; 8]);
    let memory = OwnedFd::from(client.memory.try_clone().expect("the memfd"));
    let error = import(&importer, &memory, argb, TWO_BY_ONE, 8, false).expect_err("no DMA-BUF");
    assert_eq!(
        atomos_error::said(&error),
        "plane 0's descriptor is no DMA-BUF"
    );
    // An eventfd is an anonymous inode, as a DMA-BUF is, of no length.
    let event = atomos_syscall::event::eventfd(0, atomos_syscall::event::EventfdFlags::empty())
        .expect("an eventfd");
    assert!(matches!(
        import(&importer, &event, argb, TWO_BY_ONE, 8, false),
        Err(Error::Misplaced(Misplaced::Outside {
            plane: 0,
            end: 8,
            length: 0
        }))
    ));
    // A buffer of one page, which a picture of 32 rows of 128 pixels at
    // 512 bytes a row overruns; and a stride shorter than a row.
    let tall = Size {
        width: 128,
        height: 32,
    };
    assert!(matches!(
        import(&importer, &client.buffer, argb, tall, 512, false),
        Err(Error::Misplaced(Misplaced::Outside {
            plane: 0,
            end: 16_384,
            length: 4096
        }))
    ));
    assert!(matches!(
        import(&importer, &client.buffer, argb, TWO_BY_ONE, 4, false),
        Err(Error::Misplaced(Misplaced::StrideShort { .. }))
    ));
}

#[test]
fn an_imported_texture_holds_no_pixels_to_upload_into() {
    let mut renderer = renderer();
    let importer = renderer.importer().expect("an importer");
    let client = shared(&[0; 8]);
    let texture = import(
        &importer,
        &client.buffer,
        fourcc(*b"AR24"),
        TWO_BY_ONE,
        8,
        false,
    )
    .expect("imported");
    assert!(matches!(
        renderer.update(&texture, Rect::of(TWO_BY_ONE), 8, &[0; 8]),
        Err(Error::Imported)
    ));
}
