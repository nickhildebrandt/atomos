// SPDX-License-Identifier: Apache-2.0

//! The atomos mark -- a nucleus in an orbit that is open where its electron
//! is -- and the name beside it, each drawn from one geometry of strokes
//! and discs: written as SVG for the pages and the browser's tab, and drawn
//! into pixels for what takes no SVG, the preview card a shared link shows
//! and the icon a phone keeps. No font and no image program is used: the
//! name's letters are strokes of the same geometry, each pixel covered as
//! far as its distance from the stroke says, and the pixels are written as
//! PNG (RFC 2083) by `atomos-png`, as the site's every picture is.

use std::fmt::Write as _;

use atomos_palette::{Accent, Swatch};

use super::Error;
use crate::pictures;

/// A colour, red, green and blue.
pub(super) type Colour = [u8; 3];

/// A stroke or a disc, in the units of the drawing it is in.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Shape {
    /// A straight stroke with round ends.
    Segment {
        /// Where it starts.
        from: (f64, f64),
        /// Where it ends.
        to: (f64, f64),
    },
    /// A stroke along a circle with round ends, from `start` degrees on,
    /// `sweep` degrees clockwise -- as the screen's `y` runs downwards.
    Arc {
        /// The circle's centre.
        centre: (f64, f64),
        /// Its radius.
        radius: f64,
        /// Where the stroke starts, in degrees from the `x` axis.
        start: f64,
        /// How far it runs, in degrees; 360 or more is the whole circle.
        sweep: f64,
    },
    /// A filled disc.
    Disc {
        /// Its centre.
        centre: (f64, f64),
        /// Its radius.
        radius: f64,
    },
}

/// A shape, how wide its stroke is, and its colour.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Drawn {
    /// The shape.
    pub(super) shape: Shape,
    /// Its stroke's width; a disc has none.
    pub(super) width: f64,
    /// Its colour.
    pub(super) colour: Colour,
}

/// The colours of the mark: its orbit, its nucleus, its electron.
#[derive(Debug, Clone, Copy)]
pub(super) struct Palette {
    /// The orbit.
    pub(super) orbit: Colour,
    /// The nucleus.
    pub(super) nucleus: Colour,
    /// The electron.
    pub(super) electron: Colour,
}

/// The mark on the pages, light or dark around it: GNOME's blue for the
/// orbit and the nucleus -- the default accent and the palette's blue 4 --
/// and its green 5 for the electron.
pub(super) const ON_PAGE: Palette = Palette {
    orbit: Accent::DEFAULT.srgb(),
    nucleus: Swatch::Blue4.srgb(),
    electron: Swatch::Green5.srgb(),
};

/// The mark on the dark ground of the card and the icon: the electron the
/// palette's green 4.
pub(super) const ON_DARK: Palette = Palette {
    orbit: Accent::DEFAULT.srgb(),
    nucleus: [0xf6, 0xf7, 0xf9],
    electron: Swatch::Green4.srgb(),
};

/// The dark ground, at its two ends: the page's dark background, and a
/// deeper blue.
const GROUND: [Colour; 2] = [[0x16, 0x1a, 0x21], [0x17, 0x2c, 0x4c]];

/// The side of the square the mark is drawn in.
pub(super) const SIDE: f64 = 64.0;

/// The mark, in a square of [`SIDE`].
pub(super) fn mark(palette: Palette) -> Vec<Drawn> {
    let centre = (SIDE / 2.0, SIDE / 2.0);
    let (radius, electron) = (23.0, 295.0_f64.to_radians());
    vec![
        Drawn {
            shape: Shape::Arc {
                centre,
                radius,
                start: -20.0,
                sweep: 270.0,
            },
            width: 6.0,
            colour: palette.orbit,
        },
        Drawn {
            shape: Shape::Disc {
                centre,
                radius: 9.0,
            },
            width: 0.0,
            colour: palette.nucleus,
        },
        Drawn {
            shape: Shape::Disc {
                centre: (
                    centre.0 + radius * electron.cos(),
                    centre.1 + radius * electron.sin(),
                ),
                radius: 5.5,
            },
            width: 0.0,
            colour: palette.electron,
        },
    ]
}

/// The name, `atomos`, its letters strokes of `width` (in heights of its
/// small letters) from `origin`, the start of its baseline, at `height`
/// pixels to the height of a small letter; and how wide it is.
pub(super) fn name(origin: (f64, f64), height: f64, colour: Colour) -> (Vec<Drawn>, f64) {
    let width = 0.2;
    let half = width / 2.0;
    let ring = 0.5 - half;
    let arch = (1.6 - width) / 4.0;
    let crown = -1.0 + half + arch;
    let bowl = (1.0 - width) / 4.0;
    let ringed = |x: f64| Shape::Arc {
        centre: (x + 0.5, -0.5),
        radius: ring,
        start: 0.0,
        sweep: 360.0,
    };
    let stem = |x: f64, top: f64| Shape::Segment {
        from: (x, top),
        to: (x, -half),
    };
    let letters: [(f64, Vec<Shape>); 6] = [
        (1.0, vec![ringed(0.0), stem(1.0 - half, -1.0 + half)]),
        (
            0.6,
            vec![
                stem(0.25, -1.35),
                Shape::Segment {
                    from: (half, -1.0 + half),
                    to: (0.6 - half, -1.0 + half),
                },
            ],
        ),
        (1.0, vec![ringed(0.0)]),
        (
            1.6,
            vec![
                stem(half, -1.0 + half),
                Shape::Arc {
                    centre: (half + arch, crown),
                    radius: arch,
                    start: 180.0,
                    sweep: 180.0,
                },
                stem(half + 2.0 * arch, crown),
                Shape::Arc {
                    centre: (half + 3.0 * arch, crown),
                    radius: arch,
                    start: 180.0,
                    sweep: 180.0,
                },
                stem(1.6 - half, crown),
            ],
        ),
        (1.0, vec![ringed(0.0)]),
        (
            0.8,
            vec![
                Shape::Arc {
                    centre: (0.4, -1.0 + half + bowl),
                    radius: bowl,
                    start: 90.0,
                    sweep: 240.0,
                },
                Shape::Arc {
                    centre: (0.4, -half - bowl),
                    radius: bowl,
                    start: 270.0,
                    sweep: 240.0,
                },
            ],
        ),
    ];
    let mut drawn = Vec::new();
    let mut advance = 0.0;
    for (index, (wide, shapes)) in letters.into_iter().enumerate() {
        if index > 0 {
            advance += 0.22;
        }
        for shape in shapes {
            drawn.push(Drawn {
                shape: placed(shape, (origin.0 + advance * height, origin.1), height),
                width: width * height,
                colour,
            });
        }
        advance += wide;
    }
    (drawn, advance * height)
}

/// `shape` scaled by `scale` and moved to `offset`.
fn placed(shape: Shape, offset: (f64, f64), scale: f64) -> Shape {
    let point = |(x, y): (f64, f64)| (offset.0 + x * scale, offset.1 + y * scale);
    match shape {
        Shape::Segment { from, to } => Shape::Segment {
            from: point(from),
            to: point(to),
        },
        Shape::Arc {
            centre,
            radius,
            start,
            sweep,
        } => Shape::Arc {
            centre: point(centre),
            radius: radius * scale,
            start,
            sweep,
        },
        Shape::Disc { centre, radius } => Shape::Disc {
            centre: point(centre),
            radius: radius * scale,
        },
    }
}

/// `drawn` as an SVG document of a `side` square, every number to three
/// decimals at most.
pub(super) fn svg(drawn: &[Drawn], side: f64) -> String {
    let mut text = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {s} {s}\" width=\"{s}\" \
         height=\"{s}\">",
        s = number(side)
    );
    for item in drawn {
        let colour = hex(item.colour);
        let stroked = format!(
            "fill=\"none\" stroke=\"{colour}\" stroke-width=\"{}\" stroke-linecap=\"round\"",
            number(item.width)
        );
        // Writing to a String cannot fail.
        let _ = match item.shape {
            Shape::Disc { centre, radius } => write!(
                text,
                "<circle cx=\"{}\" cy=\"{}\" r=\"{}\" fill=\"{colour}\"/>",
                number(centre.0),
                number(centre.1),
                number(radius)
            ),
            Shape::Segment { from, to } => write!(
                text,
                "<path d=\"M{} {}L{} {}\" {stroked}/>",
                number(from.0),
                number(from.1),
                number(to.0),
                number(to.1)
            ),
            Shape::Arc {
                centre,
                radius,
                sweep,
                ..
            } if sweep >= 360.0 => write!(
                text,
                "<circle cx=\"{}\" cy=\"{}\" r=\"{}\" {stroked}/>",
                number(centre.0),
                number(centre.1),
                number(radius)
            ),
            Shape::Arc {
                centre,
                radius,
                start,
                sweep,
            } => {
                let at = |angle: f64| {
                    let radians = angle.to_radians();
                    (
                        centre.0 + radius * radians.cos(),
                        centre.1 + radius * radians.sin(),
                    )
                };
                let (from, to) = (at(start), at(start + sweep));
                write!(
                    text,
                    "<path d=\"M{} {}A{r} {r} 0 {} 1 {} {}\" {stroked}/>",
                    number(from.0),
                    number(from.1),
                    u8::from(sweep > 180.0),
                    number(to.0),
                    number(to.1),
                    r = number(radius)
                )
            }
        };
    }
    text.push_str("</svg>\n");
    text
}

/// A colour as CSS writes it, `#3584e4`.
fn hex(colour: Colour) -> String {
    format!("#{}", atomos_hexadecimal::encode(colour))
}

/// `value` to three decimals at most, without trailing noughts.
fn number(value: f64) -> String {
    let fixed = format!("{value:.3}");
    let trimmed = fixed.trim_end_matches('0').trim_end_matches('.');
    if trimmed == "-0" {
        "0".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// How far `point` is from the edge of `item`: below nought inside it.
fn distance(item: &Drawn, point: (f64, f64)) -> f64 {
    let length = |(x, y): (f64, f64)| x.hypot(y);
    let towards = |(x, y): (f64, f64)| (point.0 - x, point.1 - y);
    let centreline = match item.shape {
        Shape::Disc { centre, radius } => return length(towards(centre)) - radius,
        Shape::Segment { from, to } => {
            let (along, across) = ((to.0 - from.0, to.1 - from.1), towards(from));
            let squared = along.0 * along.0 + along.1 * along.1;
            let share = if squared > 0.0 {
                ((across.0 * along.0 + across.1 * along.1) / squared).clamp(0.0, 1.0)
            } else {
                0.0
            };
            length((across.0 - along.0 * share, across.1 - along.1 * share))
        }
        Shape::Arc {
            centre,
            radius,
            start,
            sweep,
        } => {
            let offset = towards(centre);
            let angle = offset.1.atan2(offset.0).to_degrees();
            if sweep >= 360.0 || (angle - start).rem_euclid(360.0) <= sweep {
                (length(offset) - radius).abs()
            } else {
                [start, start + sweep]
                    .iter()
                    .map(|end| {
                        let radians = end.to_radians();
                        length(towards((
                            centre.0 + radius * radians.cos(),
                            centre.1 + radius * radians.sin(),
                        )))
                    })
                    .fold(f64::INFINITY, f64::min)
            }
        }
    };
    centreline - item.width / 2.0
}

/// A picture of `width` by `height` pixels: the dark ground, its two
/// colours from the top left to the bottom right, and `drawn` over it,
/// each pixel covered as far as its centre is within half a pixel of an
/// edge. Its pixels, red, green, blue and opacity, row by row.
pub(super) fn picture(width: u32, height: u32, drawn: &[Drawn]) -> Vec<u8> {
    let mut pixels = Vec::with_capacity(width as usize * height as usize * 4);
    let span = f64::from(width + height).max(1.0);
    for row in 0..height {
        for column in 0..width {
            let point = (f64::from(column) + 0.5, f64::from(row) + 0.5);
            let share = f64::from(column + row) / span;
            let mut colour: [f64; 3] = [0, 1, 2].map(|channel| {
                f64::from(GROUND[0][channel])
                    + (f64::from(GROUND[1][channel]) - f64::from(GROUND[0][channel])) * share
            });
            for item in drawn {
                let covered = (0.5 - distance(item, point)).clamp(0.0, 1.0);
                if covered > 0.0 {
                    for (channel, value) in colour.iter_mut().enumerate() {
                        *value += (f64::from(item.colour[channel]) - *value) * covered;
                    }
                }
            }
            for value in colour {
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "a channel rounded within 0 to 255"
                )]
                pixels.push(value.round().clamp(0.0, 255.0) as u8);
            }
            pixels.push(0xff);
        }
    }
    pixels
}

/// `drawn` on the dark ground, `width` by `height`, as a PNG file named
/// `what`; or the fault of a size PNG does not take.
fn encoded(what: &str, width: u32, height: u32, drawn: &[Drawn]) -> Result<Vec<u8>, Error> {
    pictures::encoded(&pictures::Pixels {
        width,
        height,
        rgba: picture(width, height, drawn),
    })
    .map_err(|why| Error::Faults(vec![format!("the site's {what}: {why}")]))
}

/// The preview card a shared link shows: the mark and the name on the dark
/// ground, `width` by `height`.
///
/// # Errors
///
/// A size PNG does not take, a fault of the site's own.
pub(super) fn card(width: u32, height: u32) -> Result<Vec<u8>, Error> {
    let (w, h) = (f64::from(width), f64::from(height));
    let size = h * 0.4;
    let scale = size / SIDE;
    let mut drawn: Vec<Drawn> = mark(ON_DARK)
        .into_iter()
        .map(|item| Drawn {
            shape: placed(item.shape, (w * 0.1, (h - size) / 2.0), scale),
            width: item.width * scale,
            colour: item.colour,
        })
        .collect();
    let (letters, _) = name(
        (w * 0.1 + size * 1.25, h / 2.0 + h * 0.075),
        h * 0.15,
        ON_DARK.nucleus,
    );
    drawn.extend(letters);
    encoded("preview card", width, height, &drawn)
}

/// The icon a phone keeps of the site: the mark on the dark ground, `side`
/// pixels square.
///
/// # Errors
///
/// A size PNG does not take, a fault of the site's own.
pub(super) fn icon(side: u32) -> Result<Vec<u8>, Error> {
    let extent = f64::from(side) * 0.8;
    let scale = extent / SIDE;
    let inset = f64::from(side) * 0.1;
    let drawn: Vec<Drawn> = mark(ON_DARK)
        .into_iter()
        .map(|item| Drawn {
            shape: placed(item.shape, (inset, inset), scale),
            width: item.width * scale,
            colour: item.colour,
        })
        .collect();
    encoded("icon", side, side, &drawn)
}

/// `/favicon.ico`, which a browser asks for unbidden: the icon at `side`
/// pixels, its PNG held whole in an ICO file's one entry, as every browser
/// since Windows Vista's reads it.
///
/// # Errors
///
/// A size PNG does not take, a fault of the site's own.
pub(super) fn favicon(side: u8) -> Result<Vec<u8>, Error> {
    let png = icon(u32::from(side))?;
    // An entry's header: its width and height (a byte each), no palette,
    // one plane, 32 bits a pixel, the PNG's length, and where it starts --
    // after the file's six bytes and the entry's sixteen.
    let mut file = vec![0, 0, 1, 0, 1, 0, side, side, 0, 0, 1, 0, 32, 0];
    file.extend(u32::try_from(png.len()).unwrap_or(u32::MAX).to_le_bytes());
    file.extend(22_u32.to_le_bytes());
    file.extend(png);
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::{
        Drawn, Error, ON_DARK, ON_PAGE, SIDE, Shape, card, distance, favicon, icon, mark, name,
        number, picture, svg,
    };

    /// The chunks of a PNG file, each its kind and its data, every CRC
    /// checked by the one reader of a PNG's framing.
    fn chunks(file: &[u8]) -> Vec<(String, Vec<u8>)> {
        atomos_png::read(file)
            .expect("a PNG")
            .map(|chunk| {
                let chunk = chunk.expect("a chunk, its CRC-32 checked");
                (
                    String::from_utf8_lossy(&chunk.kind).into_owned(),
                    chunk.data.to_vec(),
                )
            })
            .collect()
    }

    #[test]
    fn a_pixel_is_covered_as_far_as_it_is_within_a_shape() {
        let colour = [255, 255, 255];
        let disc = Drawn {
            shape: Shape::Disc {
                centre: (2.0, 2.0),
                radius: 1.0,
            },
            width: 0.0,
            colour,
        };
        assert!((distance(&disc, (2.0, 2.0)) + 1.0).abs() < 1e-9);
        let segment = Drawn {
            shape: Shape::Segment {
                from: (0.0, 0.0),
                to: (4.0, 0.0),
            },
            width: 2.0,
            colour,
        };
        assert!((distance(&segment, (2.0, 3.0)) - 2.0).abs() < 1e-9);
        assert!((distance(&segment, (6.0, 0.0)) - 1.0).abs() < 1e-9);
        let dot = Drawn {
            shape: Shape::Segment {
                from: (1.0, 1.0),
                to: (1.0, 1.0),
            },
            width: 0.0,
            colour,
        };
        assert!((distance(&dot, (4.0, 5.0)) - 5.0).abs() < 1e-9);
        // A quarter of a circle, the right to the bottom: on it, and past
        // its end, measured to the end.
        let arc = Drawn {
            shape: Shape::Arc {
                centre: (0.0, 0.0),
                radius: 10.0,
                start: 0.0,
                sweep: 90.0,
            },
            width: 0.0,
            colour,
        };
        assert!(distance(&arc, (0.0, 10.0)).abs() < 1e-9);
        assert!((distance(&arc, (-10.0, 0.0)) - 200.0_f64.sqrt()).abs() < 1e-9);
        // The ground, and a white disc over its middle.
        let pixels = picture(
            5,
            5,
            &[Drawn {
                shape: Shape::Disc {
                    centre: (2.5, 2.5),
                    radius: 1.0,
                },
                ..disc
            }],
        );
        assert_eq!(&pixels[..4], &[0x16, 0x1a, 0x21, 0xff]);
        assert_eq!(&pixels[(2 * 5 + 2) * 4..][..4], &[255, 255, 255, 255]);
    }

    #[test]
    fn the_mark_is_written_as_svg_and_the_card_and_the_icon_as_png() {
        let written = svg(&mark(ON_PAGE), SIDE);
        assert!(
            written.starts_with(
                "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 64 64\" width=\"64\" \
             height=\"64\"><path d=\"M53.613 24.134A23 23 0 1 1 24.134 10.387\" fill=\"none\" \
             stroke=\"#3584e4\" stroke-width=\"6\" stroke-linecap=\"round\"/><circle cx=\"32\" \
             cy=\"32\" r=\"9\" fill=\"#1c71d8\"/>"
            ),
            "{written}"
        );
        let (letters, wide) = name((0.0, 10.0), 10.0, ON_DARK.nucleus);
        assert!((wide - 71.0).abs() < 1e-9, "{wide}");
        let written = svg(&letters, 80.0);
        assert!(
            written.contains("<circle cx=\"5\" cy=\"5\" r=\"4\" fill=\"none\""),
            "{written}"
        );
        assert!(written.contains("<path d=\"M9 1L9 9\""), "{written}");
        assert!(
            written.contains(" 0 0 1 "),
            "an arch of half a circle: {written}"
        );
        for (file, side) in [
            (card(120, 63).expect("a card"), (120_u32, 63_u32)),
            (icon(18).expect("an icon"), (18, 18)),
        ] {
            let header = &chunks(&file)[0].1;
            assert_eq!(header[..4], side.0.to_be_bytes());
            assert_eq!(header[4..8], side.1.to_be_bytes());
        }
        let ico = favicon(32).expect("a favicon");
        assert_eq!(ico[..8], [0, 0, 1, 0, 1, 0, 32, 32]);
        assert_eq!(ico[18..22], 22_u32.to_le_bytes());
        assert_eq!(ico[22..], icon(32).expect("an icon"));
        // A side PNG does not take is the site's own fault, said by what it
        // was to be.
        let Err(Error::Faults(faults)) = card(0, 63) else {
            panic!("a card of no width refused");
        };
        assert_eq!(
            faults,
            [
                "the site's preview card: it is 0 by 63 pixels, where a picture is 1 to \
                 2147483647 each way"
            ]
        );
        assert!(matches!(favicon(0), Err(Error::Faults(_))));
        assert_eq!(
            usize::try_from(u32::from_le_bytes([ico[14], ico[15], ico[16], ico[17]])),
            Ok(ico.len() - 22)
        );
    }

    #[test]
    fn a_number_is_written_to_three_decimals_without_trailing_noughts() {
        for (value, written) in [
            (1.0, "1"),
            (1.25, "1.25"),
            (2.0 / 3.0, "0.667"),
            (-0.0001, "0"),
        ] {
            assert_eq!(number(value), written);
        }
    }
}
