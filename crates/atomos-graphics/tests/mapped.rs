// SPDX-License-Identifier: Apache-2.0

//! A frame drawn into a canvas, then onto a panel's primaries by the
//! mapping program (decision 0430), on the surfaceless display. The oracle
//! is IEC 61966-2-1's transfer, both ways, and the matrices colour-science
//! 0.4.7 gives (`matrix_RGB_to_RGB`, Bradford, each space's matrix derived
//! from its primaries): each pixel drawn is the one the standard's
//! arithmetic gives, within a step of eight bits.

mod common;

use atomos_graphics::{Canvas, Colour, Error, Rect, Renderer, Size};

use common::{pixel, renderer};

/// The identity.
const IDENTITY: [[f32; 3]; 3] = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];

/// sRGB onto Display P3 (colour-science 0.4.7).
const ONTO_P3: [[f32; 3]; 3] = [
    [0.822_461_97, 0.177_538_03, 0.0],
    [0.033_194_2, 0.966_805_8, 0.0],
    [0.017_082_63, 0.072_397_44, 0.910_519_93],
];

/// sRGB onto the test laptop's narrow panel (colour-science 0.4.7, its
/// EDID's primaries and white): sRGB's red lies outside it.
const ONTO_LAPTOP: [[f32; 3]; 3] = [
    [1.240_120_4, -0.331_085_27, 0.090_964_9],
    [-0.086_175_5, 1.250_255_6, -0.164_080_11],
    [-0.037_499_56, 0.025_919_907, 1.011_579_7],
];

/// The colours drawn, one a pixel: the primaries, grey, white, black and
/// two others.
const COLOURS: [[u8; 3]; 8] = [
    [255, 0, 0],
    [0, 255, 0],
    [0, 0, 255],
    [128, 128, 128],
    [255, 255, 255],
    [0, 0, 0],
    [200, 120, 40],
    [10, 200, 180],
];

/// The row of [`COLOURS`].
const ROW: Size = Size {
    width: 8,
    height: 1,
};

/// sRGB's transfer taken off a byte (IEC 61966-2-1).
fn decoded(byte: u8) -> f64 {
    let encoded = f64::from(byte) / 255.0;
    if encoded <= 0.040_45 {
        encoded / 12.92
    } else {
        ((encoded + 0.055) / 1.055).powf(2.4)
    }
}

/// sRGB's transfer put on linear light, clamped to nought and one, as a
/// byte (IEC 61966-2-1).
fn encoded(linear: f64) -> f64 {
    let linear = linear.clamp(0.0, 1.0);
    let encoded = if linear <= 0.003_130_8 {
        linear * 12.92
    } else {
        1.055 * linear.powf(1.0 / 2.4) - 0.055
    };
    encoded * 255.0
}

/// A canvas holding [`COLOURS`], one a pixel.
fn painted(renderer: &mut Renderer) -> Canvas {
    let mut canvas = renderer.canvas(ROW).expect("a canvas");
    assert_eq!(canvas.size(), ROW);
    let whole = [Rect::of(ROW)];
    let mut frame = renderer.frame_on(&mut canvas).expect("a frame");
    frame.clear(Colour::BLACK, &whole);
    for (x, colour) in (0..).zip(COLOURS) {
        let at = Rect {
            x,
            y: 0,
            width: 1,
            height: 1,
        };
        frame.fill(at, Colour::opaque(colour), &whole);
    }
    frame.finish().expect("drawn");
    canvas
}

/// The row drawn from `canvas` by `matrix`, read back.
fn mapped(renderer: &mut Renderer, canvas: &Canvas, matrix: &[[f32; 3]; 3]) -> Vec<u8> {
    let mut output = renderer.offscreen(ROW).expect("a framebuffer");
    let mut frame = renderer.frame(&mut output).expect("a frame");
    frame.clear(Colour::TRANSPARENT, &[Rect::of(ROW)]);
    frame.draw_mapped(canvas, matrix, &[Rect::of(ROW)]);
    frame.finish().expect("drawn");
    renderer.read(&output, Rect::of(ROW)).expect("its pixels")
}

/// Asserts that each pixel of `pixels` is its colour of [`COLOURS`] taken
/// through `matrix` by the standard's arithmetic, within a step, and
/// opaque.
fn each_as_the_standard_maps_it(pixels: &[u8], matrix: &[[f32; 3]; 3]) {
    for (x, colour) in (0..).zip(COLOURS) {
        let linear = colour.map(decoded);
        let read = pixel(pixels, ROW.width, x, 0);
        for (channel, row) in matrix.iter().enumerate() {
            let mapped: f64 = row
                .iter()
                .zip(linear)
                .map(|(weight, value)| f64::from(*weight) * value)
                .sum();
            let expected = encoded(mapped);
            assert!(
                (f64::from(read[channel]) - expected).abs() <= 1.0,
                "{colour:?} channel {channel}: {} against {expected}",
                read[channel]
            );
        }
        assert_eq!(read[3], 255, "opaque");
    }
}

/// Verifies: REQ-DISPLAY-13. Technique: partition. Oracle: specification.
/// The identity keeps every colour; sRGB's colours land where IEC
/// 61966-2-1 and colour-science's matrix put them on Display P3, and on
/// the laptop's narrow panel, where red is clipped to the panel's own.
#[test]
fn a_canvas_is_drawn_onto_a_panel_s_primaries_as_the_standards_map_it() {
    let mut renderer = renderer();
    let canvas = painted(&mut renderer);
    let kept = mapped(&mut renderer, &canvas, &IDENTITY);
    for (x, colour) in (0..).zip(COLOURS) {
        let read = pixel(&kept, ROW.width, x, 0);
        for channel in 0..3 {
            assert!(
                read[channel].abs_diff(colour[channel]) <= 1,
                "{colour:?}: {read:?}"
            );
        }
    }
    each_as_the_standard_maps_it(&mapped(&mut renderer, &canvas, &ONTO_P3), &ONTO_P3);
    let laptop = mapped(&mut renderer, &canvas, &ONTO_LAPTOP);
    each_as_the_standard_maps_it(&laptop, &ONTO_LAPTOP);
    assert_eq!(
        pixel(&laptop, ROW.width, 0, 0)[..3],
        [255, 0, 0],
        "red clipped"
    );
}

/// Verifies: REQ-DISPLAY-13. Technique: boundary, fault-injection.
/// Oracle: specification. A canvas of no pixel or past GL's size is
/// refused; a canvas another renderer made is neither drawn into nor
/// drawn.
#[test]
fn a_canvas_out_of_bounds_or_of_another_renderer_is_refused() {
    let mut renderer = renderer();
    let empty = Size {
        width: 0,
        height: 4,
    };
    assert!(matches!(
        renderer.canvas(empty),
        Err(Error::Empty { size }) if size == empty
    ));
    let huge = Size {
        width: u32::MAX,
        height: 1,
    };
    assert!(matches!(renderer.canvas(huge), Err(Error::TooLarge { .. })));
    let mut other = common::renderer();
    let mut theirs = other.canvas(ROW).expect("a canvas");
    assert!(matches!(
        renderer.frame_on(&mut theirs),
        Err(Error::Foreign { what }) if what == "canvas"
    ));
    let mut output = renderer.offscreen(ROW).expect("a framebuffer");
    let mut frame = renderer.frame(&mut output).expect("a frame");
    frame.draw_mapped(&theirs, &IDENTITY, &[Rect::of(ROW)]);
    assert!(matches!(
        frame.finish(),
        Err(Error::Foreign { what }) if what == "canvas"
    ));
}
