// SPDX-License-Identifier: Apache-2.0

//! What a deleted texture leaves behind on the surfaceless display, on
//! Mesa: the driver keeps a texture's storage while the sampler views its
//! last draw bound name it, and lets go of it only at its next draw of a
//! program that samples. A frame after a deletion that only clears would
//! leave it held; the renderer's first frame after one ends with a draw of
//! no area, so that the storage goes with that frame, and no pixel
//! changes. The other test of the file runs beside it in the same process,
//! and allocates kilobytes where this one counts mebibytes.

mod common;

use atomos_graphics::{Colour, Format, Offscreen, Rect, Renderer, Size};

use common::{output, pixel, renderer};

/// The side of the texture deleted: 2048 pixels square, 16 MiB, far more
/// than what else the process allocates while it is measured.
const SIDE: u32 = 2048;

/// What of the texture's 16 MiB counts as held or let go of: three
/// quarters, for what else the process allocates and frees meanwhile.
const COUNTED_KIB: u64 = 12 * 1024;

/// The process's anonymous memory, in KiB, as the kernel counts it
/// (`/proc/self/smaps_rollup`'s `Anonymous`).
fn anonymous_kib() -> u64 {
    let rollup = std::fs::read_to_string("/proc/self/smaps_rollup").expect("the rollup");
    rollup
        .lines()
        .find_map(|line| line.strip_prefix("Anonymous:"))
        .and_then(|value| value.split_whitespace().next()?.parse().ok())
        .unwrap_or_else(|| panic!("no Anonymous line: {rollup}"))
}

/// A frame of `output` that clears `damage` to `colour` and nothing else,
/// read back whole: what it drew, once GL drew it.
fn cleared(
    renderer: &mut Renderer,
    output: &mut Offscreen,
    colour: Colour,
    damage: &[Rect],
) -> Vec<u8> {
    let mut frame = renderer.frame(output).expect("a frame");
    frame.clear(colour, damage);
    frame.finish().expect("the frame");
    let size = output.size();
    renderer.read(output, Rect::of(size)).expect("the pixels")
}

/// A texture of `edge` pixels square, uploaded, drawn once into `output`
/// and read back, so that the driver holds its storage and its draw's
/// bindings name it.
fn drawn_texture(renderer: &mut Renderer, output: &mut Offscreen, edge: u32) {
    let size = Size {
        width: edge,
        height: edge,
    };
    let stride = usize::try_from(edge * 4).expect("a stride");
    let pixels = vec![0x80_u8; stride * usize::try_from(edge).expect("rows")];
    let texture = renderer
        .upload(Format::Argb8888, size, stride, &pixels)
        .expect("the texture");
    drop(pixels);
    let target = Rect::of(output.size());
    let mut frame = renderer.frame(output).expect("a frame");
    frame.draw(&texture, Rect::of(size), target, 1.0, &[target]);
    frame.finish().expect("the frame");
    let _drawn = renderer.read(output, target).expect("the pixels");
}

/// Verifies: M22.32.
///
/// M22.32 (desktop-quality ST-5). Technique: scenario on Mesa's
/// driver. Oracle: the kernel's count of the process's anonymous memory.
#[test]
fn a_deleted_texture_s_storage_goes_with_the_next_frame_that_only_clears() {
    // ST-5 (desktop-quality): what a crashed client's window held is let
    // go of. The texture deleted, the next frame clears the place it was
    // drawn and draws nothing else -- the compositor's frame after a
    // window went -- and its storage is gone once that frame is drawn.
    // Red without the renderer's draw of no area: the storage stays.
    let mut renderer = renderer();
    let size = Size {
        width: 64,
        height: 64,
    };
    let mut output = output(&mut renderer, size);
    let before = anonymous_kib();
    let texture = {
        drawn_texture(&mut renderer, &mut output, SIDE);
        anonymous_kib()
    };
    assert!(
        texture >= before + COUNTED_KIB,
        "the texture's storage was not counted: {before} KiB before, {texture} KiB with it"
    );
    // The texture is dropped inside drawn_texture: deleted, its draw's
    // bindings still naming it.
    let _pixels = cleared(&mut renderer, &mut output, Colour::BLACK, &[Rect::of(size)]);
    let after = anonymous_kib();
    assert!(
        after + COUNTED_KIB <= texture,
        "the deleted texture's storage is still held after a frame that cleared: {texture} KiB \
         with it, {after} KiB after"
    );
}

/// A frame of `output` that fills it grey and then clears `damage` to
/// `colour`, read back whole.
fn grey_then_cleared(
    renderer: &mut Renderer,
    output: &mut Offscreen,
    colour: Colour,
    damage: &[Rect],
) -> Vec<u8> {
    let size = output.size();
    let mut frame = renderer.frame(output).expect("a frame");
    frame.fill(
        Rect::of(size),
        Colour::opaque([0x80, 0x80, 0x80]),
        &[Rect::of(size)],
    );
    frame.clear(colour, damage);
    frame.finish().expect("the frame");
    renderer.read(output, Rect::of(size)).expect("the pixels")
}

/// Verifies: M22.32.
///
/// M22.32 (desktop-quality ST-5). Technique: equivalence of a
/// frame after a deletion and one without. Oracle: the frame drawn without.
#[test]
fn the_frame_after_a_deletion_draws_the_pixels_it_draws_without_one() {
    // The first frame after a deletion ends with a draw of no area; what it
    // holds is what the same frame holds with no texture deleted before it,
    // byte for byte, for every channel's steps and a translucent colour,
    // inside its damage and outside it.
    let mut renderer = renderer();
    let size = Size {
        width: 32,
        height: 16,
    };
    let damage = [
        Rect {
            x: 2,
            y: 3,
            width: 7,
            height: 5,
        },
        Rect {
            x: 20,
            y: 0,
            width: 12,
            height: 16,
        },
    ];
    let steps = (0..=u8::MAX).step_by(17).map(|step| {
        let byte = |shift: u8| f32::from(step.wrapping_add(shift)) / 255.0;
        Colour {
            red: byte(0),
            green: byte(85),
            blue: byte(170),
            alpha: 1.0,
        }
    });
    let translucent = Colour {
        red: 0.25,
        green: 0.5,
        blue: 1.0 / 3.0,
        alpha: 0.5,
    };
    for colour in steps.chain([translucent]) {
        // No texture deleted since the last frame.
        let mut alone = output(&mut renderer, size);
        let expected = grey_then_cleared(&mut renderer, &mut alone, colour, &damage);
        // A texture deleted: the next frame ends with the draw of no area.
        let mut after = output(&mut renderer, size);
        let texture = renderer
            .upload(
                Format::Argb8888,
                Size {
                    width: 1,
                    height: 1,
                },
                4,
                &[0, 0, 0, 0],
            )
            .expect("a texture");
        drop(texture);
        let found = grey_then_cleared(&mut renderer, &mut after, colour, &damage);
        assert_eq!(found, expected, "{colour:?}");
        // Outside the damage, the grey drawn before the clear.
        assert_eq!(
            pixel(&found, size.width, 0, 0),
            [0x80, 0x80, 0x80, 0xff],
            "{colour:?}"
        );
    }
}
