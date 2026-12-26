// SPDX-License-Identifier: Apache-2.0

//! The renderer on the surfaceless display: what a frame draws, read back
//! pixel by pixel, and what it refuses before GL is called.

mod common;

use atomos_graphics::{Colour, Error, Format, Misfit, Offscreen, Rect, Renderer, Size};

use common::{pixel, renderer};

const RED: [u8; 4] = [255, 0, 0, 255];
const GREEN: [u8; 4] = [0, 255, 0, 255];
const BLACK: [u8; 4] = [0, 0, 0, 255];
const WHITE: Colour = Colour {
    red: 1.0,
    green: 1.0,
    blue: 1.0,
    alpha: 1.0,
};

/// An offscreen output of `size`, cleared black.
fn output(renderer: &mut Renderer, size: Size) -> Offscreen {
    let mut output = renderer.offscreen(size).expect("an offscreen framebuffer");
    let mut frame = renderer.frame(&mut output).expect("a frame");
    frame.clear(Colour::BLACK, &[Rect::of(size)]);
    frame.finish().expect("the frame");
    output
}

/// Red then green, two pixels in `format`'s byte order, with `alpha` in an
/// alpha byte and nought in an unused one.
fn red_then_green(format: Format) -> Vec<u8> {
    match format {
        Format::Argb8888 => vec![0, 0, 255, 255, 0, 255, 0, 255],
        Format::Xrgb8888 => vec![0, 0, 255, 0, 0, 255, 0, 0],
        Format::Abgr8888 => vec![255, 0, 0, 255, 0, 255, 0, 255],
        Format::Xbgr8888 => vec![255, 0, 0, 0, 0, 255, 0, 0],
    }
}

#[test]
fn an_opaque_colour_of_bytes_is_read_back_as_the_same_bytes() {
    // Every byte in every channel: a column of a strip 256 pixels wide
    // each, red rising, green falling and blue red's nibbles swapped --
    // each a permutation of the bytes -- as a picture of the screen holds
    // a colour a test looks for.
    let mut renderer = renderer();
    let size = Size {
        width: 256,
        height: 1,
    };
    let mut output = output(&mut renderer, size);
    let mut frame = renderer.frame(&mut output).expect("a frame");
    let bytes = |x: u8| [x, u8::MAX - x, x.rotate_left(4)];
    for x in 0..=u8::MAX {
        let rect = Rect {
            x: i32::from(x),
            y: 0,
            width: 1,
            height: 1,
        };
        frame.fill(rect, Colour::opaque(bytes(x)), &[Rect::of(size)]);
    }
    frame.finish().expect("the frame");
    let pixels = renderer.read(&output, Rect::of(size)).expect("the pixels");
    for x in 0..=u8::MAX {
        let [red, green, blue] = bytes(x);
        assert_eq!(
            pixel(&pixels, 256, u32::from(x), 0),
            [red, green, blue, u8::MAX],
            "at {x}"
        );
    }
}

#[test]
fn a_filled_rectangle_is_where_it_was_drawn_counted_from_the_top_left() {
    let mut renderer = renderer();
    let size = Size {
        width: 8,
        height: 4,
    };
    let mut output = output(&mut renderer, size);
    let mut frame = renderer.frame(&mut output).expect("a frame");
    frame.fill(
        Rect {
            x: 1,
            y: 0,
            width: 2,
            height: 1,
        },
        Colour {
            red: 1.0,
            green: 0.0,
            blue: 0.0,
            alpha: 1.0,
        },
        &[Rect::of(size)],
    );
    frame.finish().expect("the frame");
    let pixels = renderer.read(&output, Rect::of(size)).expect("the pixels");
    assert_eq!(pixels.len(), 8 * 4 * 4);
    for y in 0..4 {
        for x in 0..8 {
            let expected = if y == 0 && (1..3).contains(&x) {
                RED
            } else {
                BLACK
            };
            assert_eq!(pixel(&pixels, 8, x, y), expected, "at {x},{y}");
        }
    }
}

#[test]
fn every_format_is_sampled_as_its_colours() {
    let mut renderer = renderer();
    let size = Size {
        width: 2,
        height: 1,
    };
    for format in Format::ALL {
        let mut output = output(&mut renderer, size);
        let texture = renderer
            .upload(format, size, 8, &red_then_green(format))
            .expect("the texture");
        assert_eq!((texture.size(), texture.format()), (size, Some(format)));
        let mut frame = renderer.frame(&mut output).expect("a frame");
        frame.draw(
            &texture,
            Rect::of(size),
            Rect::of(size),
            1.0,
            &[Rect::of(size)],
        );
        frame.finish().expect("the frame");
        let pixels = renderer.read(&output, Rect::of(size)).expect("the pixels");
        assert_eq!(
            [pixel(&pixels, 2, 0, 0), pixel(&pixels, 2, 1, 0)],
            [RED, GREEN],
            "{format:?}"
        );
    }
}

#[test]
fn a_frame_draws_only_inside_its_damage() {
    let mut renderer = renderer();
    let size = Size {
        width: 4,
        height: 4,
    };
    let mut output = output(&mut renderer, size);
    let damage = [
        Rect {
            x: 2,
            y: 1,
            width: 1,
            height: 1,
        },
        Rect {
            x: 0,
            y: 3,
            width: 1,
            height: 1,
        },
    ];
    let mut frame = renderer.frame(&mut output).expect("a frame");
    frame.fill(Rect::of(size), WHITE, &damage);
    frame.finish().expect("the frame");
    let pixels = renderer.read(&output, Rect::of(size)).expect("the pixels");
    let white = [255; 4];
    for y in 0..4 {
        for x in 0..4 {
            let expected = if (x, y) == (2, 1) || (x, y) == (0, 3) {
                white
            } else {
                BLACK
            };
            assert_eq!(pixel(&pixels, 4, x, y), expected, "at {x},{y}");
        }
    }
    // A clear inside damage alone, too.
    let mut frame = renderer.frame(&mut output).expect("a frame");
    frame.clear(
        Colour::TRANSPARENT,
        &[Rect {
            x: 3,
            y: 3,
            width: 1,
            height: 1,
        }],
    );
    frame.finish().expect("the frame");
    let corner = renderer
        .read(
            &output,
            Rect {
                x: 2,
                y: 3,
                width: 2,
                height: 1,
            },
        )
        .expect("the pixels");
    assert_eq!(corner, [0, 0, 0, 255, 0, 0, 0, 0]);
}

#[test]
fn a_damaged_region_is_uploaded_again_from_its_band_and_nothing_else() {
    let mut renderer = renderer();
    let size = Size {
        width: 4,
        height: 4,
    };
    let stride = 20;
    let red: Vec<u8> = (0..stride * 4)
        .map(|byte| {
            if byte % 4 == 0 || byte % 4 == 3 {
                255
            } else {
                0
            }
        })
        .collect();
    let texture = renderer
        .upload(Format::Abgr8888, size, stride, &red)
        .expect("the texture");
    // The band a compositor reads of the client's buffer: from the
    // region's first row, at column 0, up to the region's right edge in
    // its last row. Pixels of the band outside the region are not taken.
    let region = Rect {
        x: 1,
        y: 1,
        width: 2,
        height: 2,
    };
    let mut band = vec![0x55; stride + 3 * 4];
    for row in band.chunks_mut(stride) {
        for pixel in row[4..12].chunks_mut(4) {
            pixel.copy_from_slice(&GREEN);
        }
    }
    assert!(matches!(
        renderer.update(&texture, region, stride, &band[..band.len() - 1]),
        Err(Error::Upload(Misfit::Short {
            length: 31,
            needed: 32
        }))
    ));
    renderer
        .update(&texture, region, stride, &band)
        .expect("the update");
    // A region with no pixel uploads nothing and is refused as outside.
    assert!(matches!(
        renderer.update(
            &texture,
            Rect {
                x: 0,
                y: 0,
                width: 0,
                height: 1
            },
            stride,
            &band
        ),
        Err(Error::Outside { .. })
    ));
    let mut output = output(&mut renderer, size);
    let mut frame = renderer.frame(&mut output).expect("a frame");
    frame.draw(
        &texture,
        Rect::of(size),
        Rect::of(size),
        1.0,
        &[Rect::of(size)],
    );
    frame.finish().expect("the frame");
    let pixels = renderer.read(&output, Rect::of(size)).expect("the pixels");
    for y in 0..4 {
        for x in 0..4 {
            let expected = if (1..3).contains(&y) && (1..3).contains(&x) {
                GREEN
            } else {
                RED
            };
            assert_eq!(pixel(&pixels, 4, x, y), expected, "at {x},{y}");
        }
    }
}

#[test]
fn a_texture_is_scaled_and_blended_with_its_alpha() {
    let mut renderer = renderer();
    let size = Size {
        width: 4,
        height: 4,
    };
    let texture = renderer
        .upload(
            Format::Abgr8888,
            Size {
                width: 1,
                height: 1,
            },
            4,
            &[0, 255, 0, 255],
        )
        .expect("the texture");
    let mut output = output(&mut renderer, size);
    let mut frame = renderer.frame(&mut output).expect("a frame");
    frame.draw(
        &texture,
        Rect {
            x: 0,
            y: 0,
            width: 1,
            height: 1,
        },
        Rect {
            x: 0,
            y: 0,
            width: 2,
            height: 2,
        },
        1.0,
        &[Rect::of(size)],
    );
    frame.draw(
        &texture,
        Rect {
            x: 0,
            y: 0,
            width: 1,
            height: 1,
        },
        Rect {
            x: 2,
            y: 2,
            width: 2,
            height: 2,
        },
        0.5,
        &[Rect::of(size)],
    );
    frame.finish().expect("the frame");
    let pixels = renderer.read(&output, Rect::of(size)).expect("the pixels");
    assert_eq!(pixel(&pixels, 4, 1, 1), GREEN);
    let half = pixel(&pixels, 4, 3, 3);
    // Half of green over black: about 128 green, still opaque.
    assert!(
        (127..=128).contains(&half[1]) && half[0] == 0 && half[2] == 0 && half[3] == 255,
        "{half:?}"
    );
    assert_eq!(pixel(&pixels, 4, 3, 0), BLACK);
}

#[test]
fn a_texture_drawn_as_opaque_replaces_what_is_there() {
    let mut renderer = renderer();
    let size = Size {
        width: 4,
        height: 1,
    };
    // Half-transparent green, premultiplied: what a client's shadow holds.
    let texture = renderer
        .upload(
            Format::Abgr8888,
            Size {
                width: 1,
                height: 1,
            },
            4,
            &[0, 128, 0, 128],
        )
        .expect("the texture");
    let red = renderer
        .upload(
            Format::Abgr8888,
            Size {
                width: 1,
                height: 1,
            },
            4,
            &[255, 0, 0, 255],
        )
        .expect("the texture");
    let mut output = output(&mut renderer, size);
    let mut frame = renderer.frame(&mut output).expect("a frame");
    let one = Rect {
        x: 0,
        y: 0,
        width: 1,
        height: 1,
    };
    frame.draw(&red, one, Rect::of(size), 1.0, &[Rect::of(size)]);
    let left = Rect {
        x: 0,
        y: 0,
        width: 2,
        height: 1,
    };
    let right = Rect { x: 2, ..left };
    // Blended on the left, over the red; drawn as opaque on the right.
    frame.draw(&texture, one, left, 1.0, &[left]);
    frame.draw_opaque(&texture, one, right, &[right]);
    frame.finish().expect("the frame");
    let pixels = renderer.read(&output, Rect::of(size)).expect("the pixels");
    let blended = pixel(&pixels, 4, 0, 0);
    assert!(
        (126..=128).contains(&blended[0]) && blended[1] == 128 && blended[3] == 255,
        "{blended:?}"
    );
    assert_eq!(pixel(&pixels, 4, 3, 0), [0, 128, 0, 255]);
}

#[test]
fn what_does_not_fit_an_upload_is_refused_before_gl_is_called() {
    let mut renderer = renderer();
    let size = Size {
        width: 2,
        height: 2,
    };
    assert!(matches!(
        renderer.upload(
            Format::Argb8888,
            Size {
                width: 0,
                height: 2
            },
            8,
            &[0; 16]
        ),
        Err(Error::Upload(Misfit::Empty { .. }))
    ));
    assert!(matches!(
        renderer.upload(Format::Argb8888, size, 4, &[0; 16]),
        Err(Error::Upload(Misfit::StrideShort { stride: 4, row: 8 }))
    ));
    assert!(matches!(
        renderer.upload(Format::Argb8888, size, 8, &[0; 15]),
        Err(Error::Upload(Misfit::Short {
            length: 15,
            needed: 16
        }))
    ));
    let maximum = renderer.maximum_texture();
    let wide = Size {
        width: maximum + 1,
        height: 1,
    };
    let row = (maximum as usize + 1) * 4;
    assert!(matches!(
        renderer.upload(Format::Argb8888, wide, row, &vec![0; row]),
        Err(Error::TooLarge { .. })
    ));
    let tall = Size {
        width: 1,
        height: maximum + 1,
    };
    assert!(matches!(
        renderer.upload(Format::Argb8888, tall, 4, &vec![0; row]),
        Err(Error::TooLarge { .. })
    ));
}

#[test]
fn what_does_not_fit_a_texture_or_an_output_is_refused_before_gl_is_called() {
    let mut renderer = renderer();
    let size = Size {
        width: 2,
        height: 2,
    };
    let texture = renderer
        .upload(Format::Argb8888, size, 8, &[0; 16])
        .expect("the texture");
    assert!(matches!(
        renderer.update(
            &texture,
            Rect {
                x: 1,
                y: 1,
                width: 2,
                height: 1
            },
            8,
            &[0; 16]
        ),
        Err(Error::Outside { .. })
    ));
    assert!(matches!(
        renderer.update(
            &texture,
            Rect {
                x: 1,
                y: 0,
                width: 1,
                height: 2
            },
            8,
            &[0; 15]
        ),
        Err(Error::Upload(Misfit::Short {
            length: 15,
            needed: 16
        }))
    ));
    assert!(matches!(
        renderer.offscreen(Size {
            width: 0,
            height: 1
        }),
        Err(Error::Empty { .. })
    ));
    assert!(matches!(
        renderer.offscreen(Size {
            width: u32::MAX,
            height: 1
        }),
        Err(Error::TooLarge { .. })
    ));
    let output = output(&mut renderer, size);
    assert_eq!(output.size(), size);
    assert!(matches!(
        renderer.read(
            &output,
            Rect {
                x: 1,
                y: 0,
                width: 2,
                height: 2
            }
        ),
        Err(Error::Outside { .. })
    ));
    assert!(matches!(
        renderer.read(
            &output,
            Rect {
                x: 0,
                y: -1,
                width: 1,
                height: 1
            }
        ),
        Err(Error::Outside { .. })
    ));
}

/// Each renderer makes its own context current before it calls GL, so two on
/// one thread never draw into each other's objects.
///
/// Verifies: GR-3
#[test]
fn two_renderers_on_one_thread_each_draw_in_their_own_context_gr_3() {
    // GR-3: each call makes its own context current first, so names of one
    // context never reach the other's.
    let size = Size {
        width: 1,
        height: 1,
    };
    let (mut first, mut second) = (renderer(), renderer());
    let mut red = first.offscreen(size).expect("the first output");
    let mut green = second.offscreen(size).expect("the second output");
    let mut frame = first.frame(&mut red).expect("a frame");
    frame.clear(
        Colour {
            red: 1.0,
            green: 0.0,
            blue: 0.0,
            alpha: 1.0,
        },
        &[Rect::of(size)],
    );
    frame.finish().expect("the frame");
    let mut frame = second.frame(&mut green).expect("a frame");
    frame.clear(
        Colour {
            red: 0.0,
            green: 1.0,
            blue: 0.0,
            alpha: 1.0,
        },
        &[Rect::of(size)],
    );
    frame.finish().expect("the frame");
    assert_eq!(
        first.read(&red, Rect::of(size)).expect("the first pixels"),
        RED
    );
    assert_eq!(
        second
            .read(&green, Rect::of(size))
            .expect("the second pixels"),
        GREEN
    );
}

/// A texture is deleted once, in its own context, even after its renderer
/// went.
///
/// Verifies: GR-8
#[test]
fn a_texture_outlives_its_renderer_and_is_deleted_in_its_own_context_gr_8() {
    // GR-8: the texture keeps the context, and deletes its name in it.
    let mut renderer = renderer();
    let texture = renderer
        .upload(
            Format::Argb8888,
            Size {
                width: 1,
                height: 1,
            },
            4,
            &[0; 4],
        )
        .expect("the texture");
    let framebuffer = renderer
        .offscreen(Size {
            width: 1,
            height: 1,
        })
        .expect("an output");
    drop(renderer);
    drop(framebuffer);
    drop(texture);
    // Made and dropped many times over, names are reused and stay right.
    let mut renderer = self::renderer();
    for _ in 0..200 {
        drop(
            renderer
                .upload(
                    Format::Argb8888,
                    Size {
                        width: 4,
                        height: 4,
                    },
                    16,
                    &[0; 64],
                )
                .expect("a texture"),
        );
    }
    let size = Size {
        width: 1,
        height: 1,
    };
    let texture = renderer
        .upload(Format::Abgr8888, size, 4, &GREEN)
        .expect("the texture");
    let mut output = output(&mut renderer, size);
    let mut frame = renderer.frame(&mut output).expect("a frame");
    frame.draw(
        &texture,
        Rect::of(size),
        Rect::of(size),
        1.0,
        &[Rect::of(size)],
    );
    frame.finish().expect("the frame");
    assert_eq!(
        renderer.read(&output, Rect::of(size)).expect("the pixels"),
        GREEN
    );
}

/// The arrays EGL fills are zero-filled at the size it is told, so what it
/// leaves unwritten reads as nought.
///
/// Verifies: GR-5
#[test]
fn the_display_s_dmabuf_formats_are_read_into_zeroed_memory_gr_5() {
    // GR-5: Smithay read `external_only` from memory it had reserved and
    // never written, which Mesa's software driver leaves unwritten; here it
    // is zero-filled, so a format nobody marked external is not one.
    // valgrind's memcheck runs this test with no error (decision 0113).
    let renderer = renderer();
    let formats = renderer.dmabuf_formats().expect("the formats");
    assert!(!formats.is_empty(), "Mesa imports dmabufs on every driver");
    let argb = u32::from_le_bytes(*b"AR24");
    assert!(
        formats.iter().any(|format| format.fourcc == argb),
        "{formats:?}"
    );
    // ARGB8888 is sampled as an ordinary texture on every driver: a choice
    // made on unwritten memory would be a coin toss, which memcheck reports.
    let external: Vec<u32> = formats
        .iter()
        .filter(|format| format.external_only)
        .map(|format| format.fourcc)
        .collect();
    assert!(!external.contains(&argb), "{external:?}");
}

#[test]
fn the_renderer_names_itself_and_waits_for_gl() {
    let mut renderer = renderer();
    assert_ne!(renderer.name(), "");
    assert!(renderer.maximum_texture() >= 2048);
    renderer.finish().expect("finished");
}

/// A frame makes its context current again before each call, whatever a drop
/// made current in between.
///
/// Verifies: GR-3
#[test]
fn a_frame_draws_in_its_own_context_whatever_a_drop_made_current_gr_3() {
    // GR-3: renderer A's texture, dropped while B's frame is drawn, makes
    // A's context current to delete itself; B's next call makes its own
    // current again, so B's output gets B's green.
    let size = Size {
        width: 2,
        height: 2,
    };
    let mut first = renderer();
    let theirs = first
        .upload(Format::Abgr8888, size, 8, &RED.repeat(4))
        .expect("A's texture");
    let their_output = first.offscreen(size).expect("A's output");
    drop(first);
    let mut second = renderer();
    let ours = second
        .upload(Format::Abgr8888, size, 8, &GREEN.repeat(4))
        .expect("B's texture");
    let mut output = output(&mut second, size);
    let mut frame = second.frame(&mut output).expect("B's frame");
    drop(theirs);
    frame.draw(
        &ours,
        Rect::of(size),
        Rect::of(size),
        1.0,
        &[Rect::of(size)],
    );
    drop(their_output);
    frame.fill(
        Rect {
            x: 0,
            y: 0,
            width: 1,
            height: 1,
        },
        WHITE,
        &[Rect::of(size)],
    );
    frame.finish().expect("the frame");
    let pixels = second.read(&output, Rect::of(size)).expect("the pixels");
    assert_eq!(pixel(&pixels, 2, 0, 0), [255, 255, 255, 255]);
    assert_eq!(pixel(&pixels, 2, 1, 1), GREEN);
}

/// An object another renderer made is refused before GL is called.
///
/// Verifies: GR-3
#[test]
fn what_another_renderer_made_is_refused_and_never_reaches_gl_gr_3() {
    let size = Size {
        width: 2,
        height: 2,
    };
    let mut first = renderer();
    let mut second = renderer();
    let theirs = first
        .upload(Format::Abgr8888, size, 8, &RED.repeat(4))
        .expect("A's texture");
    let mut their_output = output(&mut first, size);
    let foreign = |result: Result<(), Error>, named: &str| {
        let error = result.expect_err("refused");
        assert!(
            matches!(error, Error::Foreign { what } if what == named),
            "{}",
            atomos_error::said(&error)
        );
    };
    foreign(
        second.update(&theirs, Rect::of(size), 8, &GREEN.repeat(4)),
        "texture",
    );
    foreign(
        second.read(&their_output, Rect::of(size)).map(drop),
        "offscreen target",
    );
    foreign(
        second.frame(&mut their_output).map(drop),
        "offscreen target",
    );
    // A frame that is handed A's texture draws none of it, nor anything
    // after it, and says why.
    let ours = second
        .upload(Format::Abgr8888, size, 8, &GREEN.repeat(4))
        .expect("B's texture");
    let mut output = output(&mut second, size);
    let mut frame = second.frame(&mut output).expect("B's frame");
    frame.draw(
        &theirs,
        Rect::of(size),
        Rect::of(size),
        1.0,
        &[Rect::of(size)],
    );
    frame.draw(
        &ours,
        Rect::of(size),
        Rect::of(size),
        1.0,
        &[Rect::of(size)],
    );
    frame.clear(WHITE, &[Rect::of(size)]);
    frame.fill(Rect::of(size), WHITE, &[Rect::of(size)]);
    foreign(frame.finish(), "texture");
    let pixels = second.read(&output, Rect::of(size)).expect("the pixels");
    assert_eq!(pixel(&pixels, 2, 1, 1), BLACK);
    // A's own still draw in A.
    let mut frame = first.frame(&mut their_output).expect("A's frame");
    frame.draw(
        &theirs,
        Rect::of(size),
        Rect::of(size),
        1.0,
        &[Rect::of(size)],
    );
    frame.finish().expect("A's frame");
    let pixels = first
        .read(&their_output, Rect::of(size))
        .expect("A's pixels");
    assert_eq!(pixel(&pixels, 2, 1, 1), RED);
}

#[test]
fn a_frame_reads_what_it_holds_so_far_rows_from_the_top() {
    let mut renderer = renderer();
    let size = Size {
        width: 3,
        height: 2,
    };
    let mut output = output(&mut renderer, size);
    let mut frame = renderer.frame(&mut output).expect("a frame");
    // A red pixel at the top left, drawn in this frame; the rest is the
    // black the frame before left.
    frame.fill(
        Rect {
            x: 0,
            y: 0,
            width: 1,
            height: 1,
        },
        Colour {
            red: 1.0,
            green: 0.0,
            blue: 0.0,
            alpha: 1.0,
        },
        &[Rect::of(size)],
    );
    let read = frame.read().expect("the frame's pixels");
    frame.finish().expect("the frame");
    assert_eq!(read.len(), 3 * 2 * 4);
    assert_eq!(pixel(&read, 3, 0, 0), RED);
    assert_eq!(pixel(&read, 3, 2, 1), BLACK);
    assert_eq!(
        read,
        renderer.read(&output, Rect::of(size)).expect("the pixels")
    );
}

#[test]
fn a_failed_frame_reads_nothing_and_says_why() {
    let size = Size {
        width: 2,
        height: 2,
    };
    let mut first = renderer();
    let mut second = renderer();
    let theirs = first
        .upload(Format::Abgr8888, size, 8, &RED.repeat(4))
        .expect("A's texture");
    let mut output = output(&mut second, size);
    let mut frame = second.frame(&mut output).expect("B's frame");
    frame.draw(
        &theirs,
        Rect::of(size),
        Rect::of(size),
        1.0,
        &[Rect::of(size)],
    );
    let error = frame.read().expect_err("refused");
    assert!(
        matches!(error, Error::Foreign { what } if what == "texture"),
        "{}",
        atomos_error::said(&error)
    );
}

/// The texture of `size` that changes at every texel: what shows a
/// sampler's rounding.
fn ramp(size: Size) -> Vec<u8> {
    (0..size.width * size.height)
        .flat_map(|texel| {
            let value = u8::try_from(texel * 37 % 251).expect("a byte");
            [value, 255 - value, value / 2, 255]
        })
        .collect()
}

#[test]
fn a_translucent_texture_drawn_in_pieces_or_over_itself_reads_as_drawn_whole() {
    // What the compositor's check relies on: within one framebuffer, a
    // frame drawn by its damage, in pieces, over what the buffer held, and
    // the same drawn whole over it match to the bit (`OpenGL` ES 3.2,
    // appendix A). This holds them so on whichever renderer runs it.
    let mut renderer = renderer();
    let size = Size {
        width: 37,
        height: 23,
    };
    let texture = renderer
        .upload(Format::Abgr8888, size, 37 * 4, &ramp(size))
        .expect("a texture");
    let output_size = Size {
        width: 64,
        height: 48,
    };
    let mut output = renderer.offscreen(output_size).expect("an output");
    let mut drawn = |renderer: &mut Renderer, pieces: &[Rect]| {
        let mut frame = renderer.frame(&mut output).expect("a frame");
        // Not 8-bit exact: a value a rasteriser may round either way.
        let grey = Colour {
            red: 0.14,
            green: 0.12,
            blue: 0.19,
            alpha: 1.0,
        };
        frame.clear(grey, pieces);
        let place = Rect {
            x: 5,
            y: 7,
            width: 37,
            height: 23,
        };
        frame.draw(&texture, Rect::of(size), place, 0.75, pieces);
        let pixels = frame.read().expect("the pixels");
        frame.finish().expect("the frame");
        pixels
    };
    let whole = drawn(&mut renderer, &[Rect::of(output_size)]);
    let pieces = [
        Rect {
            x: 0,
            y: 0,
            width: 20,
            height: 15,
        },
        Rect {
            x: 20,
            y: 0,
            width: 44,
            height: 15,
        },
        Rect {
            x: 0,
            y: 15,
            width: 20,
            height: 33,
        },
        Rect {
            x: 20,
            y: 15,
            width: 44,
            height: 33,
        },
    ];
    assert_eq!(drawn(&mut renderer, &pieces), whole);
    assert_eq!(drawn(&mut renderer, &pieces[1..2]), whole);
    assert_eq!(drawn(&mut renderer, &[Rect::of(output_size)]), whole);
}

/// The environment variable that marks the run of this test binary that
/// [`on_softpipe`] starts.
const ON_SOFTPIPE: &str = "ATOMOS_TEST_ON_SOFTPIPE";

/// Where a test on softpipe runs.
enum Softpipe {
    /// In this process, which is the run on softpipe: its renderer.
    Here(Renderer),
    /// In a process of its own, which passed: what it wrote.
    Elsewhere(String),
}

/// The renderer of the run on Mesa's softpipe, where this is that run;
/// where not, the test named `test` runs again in a process of its own on
/// softpipe, which must pass, and what it said is answered. Mesa chooses its
/// rasteriser once, from the environment, so one test of a process cannot
/// choose another. The run's renderer is the one GL named softpipe: a run
/// whose environment did not reach Mesa would draw on another rasteriser,
/// or a GPU, and pass for the wrong reason.
fn on_softpipe(test: &str) -> Softpipe {
    if std::env::var_os(ON_SOFTPIPE).is_some() {
        let renderer = renderer();
        assert!(
            renderer.name().starts_with("softpipe"),
            "LIBGL_ALWAYS_SOFTWARE and GALLIUM_DRIVER chose softpipe, but GL renders with {:?}",
            renderer.name()
        );
        return Softpipe::Here(renderer);
    }
    let run = atomos_testkit::run::command(std::env::current_exe().expect("this test binary"))
        .args([
            "--exact",
            test,
            "--include-ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ON_SOFTPIPE, "1")
        .env("LIBGL_ALWAYS_SOFTWARE", "1")
        .env("GALLIUM_DRIVER", "softpipe")
        .output()
        .expect("the test run again");
    assert!(
        run.status.success(),
        "on softpipe:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    Softpipe::Elsewhere(String::from_utf8_lossy(&run.stdout).into_owned())
}

/// A window's pixels of `size`, `seed` apart from another's: light greys
/// of every shade, opaque but for a translucent border 12 pixels wide, as
/// a window's shadow.
fn windowed(size: Size, seed: u32) -> Vec<u8> {
    let mut state = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    let mut pixels = Vec::new();
    for y in 0..size.height {
        for x in 0..size.width {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let border = x < 12 || y < 12 || x + 12 >= size.width || y + 12 >= size.height;
            let [low, high, ..] = state.to_le_bytes();
            let alpha = if border { low } else { 255 };
            let grey = u16::from(200 + high % 50) * u16::from(alpha) / 255;
            let grey = u8::try_from(grey).expect("a byte");
            pixels.extend_from_slice(&[grey, grey, grey, alpha]);
        }
    }
    pixels
}

#[test]
fn a_frame_drawn_layer_by_layer_in_pieces_is_the_frame_drawn_whole() {
    // Measured in the desktop's QEMU test (measurement 0155): softpipe
    // keeps the colours it blends at more precision in its tile cache and
    // rounds a tile only as it evicts it, so five overlapping windows on a
    // 1280x800 output, drawn by the damage of one frame there, differed
    // from the same drawn whole by a step at 20 translucent pixels. Drawn
    // layer by layer, each layer in the target's pixels before the next,
    // they are the same to the bit.
    let Softpipe::Here(mut renderer) =
        on_softpipe("a_frame_drawn_layer_by_layer_in_pieces_is_the_frame_drawn_whole")
    else {
        return;
    };
    let size = Size {
        width: 1280,
        height: 800,
    };
    let place = |x, y, width, height| Rect {
        x,
        y,
        width,
        height,
    };
    let windows = [
        place(99, 105, 1082, 602),
        place(144, 0, 992, 812),
        place(189, 105, 902, 602),
        place(241, 198, 798, 416),
        place(399, 152, 482, 508),
    ];
    let textures: Vec<_> = windows
        .iter()
        .zip(1..)
        .map(|(window, seed)| {
            let of = Size {
                width: window.width,
                height: window.height,
            };
            renderer
                .upload(
                    Format::Abgr8888,
                    of,
                    usize::try_from(of.width * 4).expect("a stride"),
                    &windowed(of, seed),
                )
                .expect("a texture")
        })
        .collect();
    // The damage of that frame, as the compositor's scene found it.
    let damage = [
        place(256, 166, 90, 34),
        place(241, 200, 798, 414),
        place(241, 198, 15, 2),
        place(346, 198, 693, 2),
        place(399, 152, 482, 46),
        place(399, 614, 482, 46),
    ];
    let background = Colour {
        red: 36.0 / 255.0,
        green: 31.0 / 255.0,
        blue: 49.0 / 255.0,
        alpha: 1.0,
    };
    let mut output = renderer.offscreen(size).expect("an output");
    let mut frame = renderer.frame(&mut output).expect("a frame");
    frame.set_layer_by_layer(true);
    frame.clear(background, &damage);
    for (texture, window) in textures.iter().zip(&windows) {
        frame.draw(texture, Rect::of(texture.size()), *window, 1.0, &damage);
    }
    let drawn = frame.read().expect("the frame drawn by its damage");
    frame.clear(background, &[Rect::of(size)]);
    for (texture, window) in textures.iter().zip(&windows) {
        frame.draw(
            texture,
            Rect::of(texture.size()),
            *window,
            1.0,
            &[Rect::of(size)],
        );
    }
    let whole = frame.read().expect("the frame drawn whole");
    frame.finish().expect("the frame");
    let inside = |index: usize| {
        let (x, y) = (index % 1280, index / 1280);
        damage.iter().any(|piece| {
            let (left, top) = (
                piece.x.unsigned_abs() as usize,
                piece.y.unsigned_abs() as usize,
            );
            (left..left + piece.width as usize).contains(&x)
                && (top..top + piece.height as usize).contains(&y)
        })
    };
    let differing: Vec<usize> = drawn
        .chunks(4)
        .zip(whole.chunks(4))
        .enumerate()
        .filter(|(index, (one, other))| inside(*index) && one != other)
        .map(|(index, _)| index)
        .collect();
    assert_eq!(differing, Vec::<usize>::new());
}

#[test]
fn pixels_drawn_into_where_they_lie_are_the_texture_s_next_revision() {
    // An imported buffer is never uploaded: its client draws into it where
    // it lies, and what it damaged is counted as an update's region is.
    let mut renderer = renderer();
    let size = Size {
        width: 4,
        height: 4,
    };
    let texture = renderer
        .upload(Format::Abgr8888, size, 16, &[0; 64])
        .expect("the texture");
    let first = texture.revision();
    let region = Rect {
        x: 1,
        y: 1,
        width: 2,
        height: 2,
    };
    texture.drawn_into(region);
    assert_eq!(texture.revision(), first + 1);
    assert_eq!(
        texture
            .changed_since(first)
            .map(Iterator::collect::<Vec<_>>),
        Some(vec![region])
    );
    // A region reaching past the texture is the whole of it.
    texture.drawn_into(Rect {
        x: 3,
        y: 3,
        width: 2,
        height: 2,
    });
    assert_eq!(
        texture
            .changed_since(first + 1)
            .map(Iterator::collect::<Vec<_>>),
        Some(vec![Rect::of(size)])
    );
}

/// Verifies: R22.33. Technique: measurement. Oracle: none but the count --
/// what deleting a client's textures costs the compositor on softpipe, in
/// the clean-up after a client gone (`Texture::drop`: its context made
/// current, `glDeleteTextures`), by size and number: each texture uploaded
/// and drawn once, as a surface's is, then all dropped together, the
/// thread's processor time and the clock's said (roadmap M22.442).
#[test]
#[ignore = "a measurement: run it with --ignored when what deleting textures costs on softpipe is measured again (roadmap M22.442), in a release build, its figures said with --nocapture"]
fn what_deleting_textures_costs_on_softpipe() {
    let mut renderer = match on_softpipe("what_deleting_textures_costs_on_softpipe") {
        Softpipe::Here(renderer) => renderer,
        Softpipe::Elsewhere(output) => {
            // The figures of the run on softpipe, said here too.
            println!("{output}");
            return;
        }
    };
    let clock = atomos_syscall::time::ClockId::ThreadCpuTime(
        atomos_syscall::thread::gettid().expect("own"),
    );
    let processor = || {
        let read = atomos_syscall::time::clock_gettime(clock).expect("read");
        u128::from(read.tv_sec.unsigned_abs()) * 1_000_000_000
            + u128::from(read.tv_nsec.unsigned_abs())
    };
    let target = Size {
        width: 64,
        height: 64,
    };
    let mut output = renderer.offscreen(target).expect("an output");
    for (width, height) in [(64, 64), (256, 256), (1280, 800), (1920, 1080)] {
        for count in [1_usize, 16, 64] {
            let size = Size { width, height };
            let stride = usize::try_from(width * 4).expect("a stride");
            let pixels = windowed(size, width);
            let textures: Vec<_> = (0..count)
                .map(|_| {
                    renderer
                        .upload(Format::Abgr8888, size, stride, &pixels)
                        .expect("a texture")
                })
                .collect();
            let mut frame = renderer.frame(&mut output).expect("a frame");
            for texture in &textures {
                frame.draw(
                    texture,
                    Rect::of(size),
                    Rect::of(target),
                    1.0,
                    &[Rect::of(target)],
                );
            }
            frame.finish().expect("the frame");
            let (began, wall) = (processor(), std::time::Instant::now());
            let dropped = textures.len();
            drop(textures);
            let used = processor().saturating_sub(began);
            let passed = wall.elapsed();
            assert_eq!(dropped, count);
            println!(
                "{count} texture(s) of {width}x{height} deleted: {} us of the thread's processor, \
                 {} us of the clock",
                used / 1000,
                passed.as_micros()
            );
        }
    }
}
