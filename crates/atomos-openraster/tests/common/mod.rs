// SPDX-License-Identifier: Apache-2.0

//! What the project file's tests share: pictures made by the `png` crate's
//! encoder and read back by its decoder -- a reader of PNG that is not this
//! crate's -- and the project every test begins from.

#![allow(
    dead_code,
    reason = "each test file uses a part of the helpers, and a helper one file leaves unused is no fault"
)]

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{Cursor, Read};

use atomos_archive::zip::{Header, Method, Writer};
use atomos_openraster::limits::Limits;
use atomos_openraster::stack::{
    Composite, Files, Group, Layer, Node, Properties, Resolution, Stack,
};
use atomos_openraster::svg::{
    Cap, Drawing, Figure, IDENTITY, Join, Paint, Point, Segment, Shape, Style, Text,
};
use atomos_openraster::{Content, Editable, Loaded, Original, Project, read};

/// What the tests' readings may hold: a gibibyte, far past what any of
/// their projects holds but where a test says its own.
pub(crate) const MEMORY: u64 = 1 << 30;

/// The limits the tests read and write under: [`MEMORY`], and every other
/// bound at its stated figure.
pub(crate) const LIMITS: Limits = Limits::new(MEMORY);

/// The colour of a pixel of the sample's photo at `x`, `y`.
pub(crate) fn photo(x: u32, y: u32) -> [u8; 4] {
    let byte = |value: u32| u8::try_from(value % 256).expect("a byte");
    [byte(x * 4), byte(y * 5), 128, 255]
}

/// A PNG of `width` by `height` pixels, red, green, blue and alpha of eight
/// bits each, every pixel `pixel` of its place.
pub(crate) fn picture(width: u32, height: u32, pixel: impl Fn(u32, u32) -> [u8; 4]) -> Vec<u8> {
    let mut data = Vec::new();
    for y in 0..height {
        for x in 0..width {
            data.extend(pixel(x, y));
        }
    }
    encoded(width, height, png::ColorType::Rgba, &data)
}

/// A PNG of `width` by `height` pixels of 8-bit grey, every pixel `level`
/// of its place.
pub(crate) fn grey(width: u32, height: u32, level: impl Fn(u32, u32) -> u8) -> Vec<u8> {
    let data: Vec<u8> = (0..height)
        .flat_map(|y| (0..width).map(move |x| (x, y)))
        .map(|(x, y)| level(x, y))
        .collect();
    encoded(width, height, png::ColorType::Grayscale, &data)
}

/// `data` encoded as a PNG of `colour`, eight bits a sample.
fn encoded(width: u32, height: u32, colour: png::ColorType, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width, height);
    encoder.set_color(colour);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder
        .write_header()
        .unwrap_or_else(|error| panic!("a header: {}", atomos_error::said(&error)));
    writer
        .write_image_data(data)
        .unwrap_or_else(|error| panic!("the pixels: {}", atomos_error::said(&error)));
    writer
        .finish()
        .unwrap_or_else(|error| panic!("the end: {}", atomos_error::said(&error)));
    out
}

/// A picture decoded: its width, its height, and its pixels as red, green,
/// blue and alpha of eight bits each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Decoded {
    /// Its width.
    pub(crate) width: u32,
    /// Its height.
    pub(crate) height: u32,
    /// Its pixels, four bytes each, row by row.
    pub(crate) pixels: Vec<u8>,
}

impl Decoded {
    /// The pixel at `x`, `y`.
    pub(crate) fn at(&self, x: u32, y: u32) -> [u8; 4] {
        let at = usize::try_from((y * self.width + x) * 4).expect("an index");
        [
            self.pixels[at],
            self.pixels[at + 1],
            self.pixels[at + 2],
            self.pixels[at + 3],
        ]
    }
}

/// The PNG `bytes` decoded by the `png` crate, expanded to eight-bit red,
/// green, blue and alpha.
pub(crate) fn decoded(bytes: &[u8]) -> Decoded {
    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .unwrap_or_else(|error| panic!("a PNG: {}", atomos_error::said(&error)));
    let mut buffer = vec![0; reader.output_buffer_size().expect("a size")];
    let frame = reader
        .next_frame(&mut buffer)
        .unwrap_or_else(|error| panic!("a frame: {}", atomos_error::said(&error)));
    let channels = frame.line_size / usize::try_from(frame.width).expect("a width");
    let pixels = buffer[..frame.buffer_size()]
        .chunks(channels)
        .flat_map(|pixel| match pixel {
            [grey] => [*grey, *grey, *grey, 255],
            [grey, alpha] => [*grey, *grey, *grey, *alpha],
            [red, green, blue] => [*red, *green, *blue, 255],
            [red, green, blue, alpha] => [*red, *green, *blue, *alpha],
            _ => panic!("{channels} channels"),
        })
        .collect();
    Decoded {
        width: frame.width,
        height: frame.height,
        pixels,
    }
}

/// The caption's drawing: a text and an arrow.
pub(crate) fn caption() -> Drawing {
    let black = Paint::Colour {
        red: 0,
        green: 0,
        blue: 0,
        opacity: 1.0,
    };
    Drawing {
        width: 32.0,
        height: 16.0,
        figures: vec![
            Figure {
                transform: IDENTITY,
                role: None,
                shape: Shape::Text(Text {
                    x: 2.0,
                    y: 12.0,
                    family: "Cantarell".to_owned(),
                    size: 11.0,
                    weight: 700,
                    italic: false,
                    fill: black,
                    line_height: 13.5,
                    lines: vec!["Look".to_owned()],
                }),
            },
            Figure {
                transform: [1.0, 0.0, 0.0, 1.0, 20.0, 2.0],
                role: Some("arrow".to_owned()),
                shape: Shape::Path {
                    segments: vec![
                        Segment::Move(Point { x: 0.0, y: 0.0 }),
                        Segment::Line(Point { x: 10.0, y: 10.0 }),
                        Segment::Move(Point { x: 6.0, y: 10.0 }),
                        Segment::Line(Point { x: 10.0, y: 10.0 }),
                        Segment::Line(Point { x: 10.0, y: 6.0 }),
                    ],
                    style: Style {
                        fill: Paint::None,
                        stroke: Paint::Colour {
                            red: 224,
                            green: 27,
                            blue: 36,
                            opacity: 1.0,
                        },
                        stroke_width: 2.0,
                        cap: Cap::Round,
                        join: Join::Round,
                    },
                },
            },
        ],
    }
}

/// The properties of a layer named `name`, else the specification's
/// defaults.
pub(crate) fn named(name: &str) -> Properties {
    Properties {
        name: name.to_owned(),
        ..Properties::default()
    }
}

/// The sample project: a canvas of 64 by 48 at 300 pixels an inch; a
/// caption above, editable as a drawing; a group of a photo -- adjusted,
/// masked, multiplied at half opacity -- and a hidden layer partly off the
/// canvas; and a locked white background.
pub(crate) fn project() -> Project<'static> {
    let caption = Node::Layer(Layer {
        properties: Properties {
            selected: true,
            ..named("Caption")
        },
        x: 4,
        y: 6,
        content: Content {
            pixels: Cow::Owned(picture(32, 16, |x, _| {
                [224, 27, 36, u8::try_from(x * 8).expect("a byte")]
            })),
            editable: Some(Editable {
                drawing: Some(caption()),
                ..Editable::default()
            }),
        },
    });
    let photo_layer = Node::Layer(Layer {
        properties: Properties {
            opacity: 0.5,
            composite: Composite::Multiply,
            ..named("Photo")
        },
        x: 0,
        y: 0,
        content: Content {
            pixels: Cow::Owned(picture(64, 48, photo)),
            editable: Some(Editable {
                original: Some(Original {
                    extension: "jpg".to_owned(),
                    bytes: Cow::Owned(b"\xff\xd8 the photo as it was opened \xff\xd9".to_vec()),
                }),
                mask: Some(Cow::Owned(grey(64, 48, |x, _| {
                    u8::try_from(x * 4).expect("a byte")
                }))),
                drawing: None,
                parameters: BTreeMap::from([
                    ("exposure".to_owned(), "0.7".to_owned()),
                    ("temperature".to_owned(), "5600".to_owned()),
                ]),
            }),
        },
    });
    let hidden = Node::Layer(Layer {
        properties: Properties {
            visible: false,
            ..named("Hidden")
        },
        x: -4,
        y: 40,
        content: Content {
            pixels: Cow::Owned(picture(8, 8, |_, _| [0, 0, 255, 255])),
            editable: None,
        },
    });
    let background = Node::Layer(Layer {
        properties: Properties {
            edit_locked: true,
            ..named("Background")
        },
        x: 0,
        y: 0,
        content: Content {
            pixels: Cow::Owned(picture(64, 48, |_, _| [255, 255, 255, 255])),
            editable: None,
        },
    });
    Project {
        stack: Stack {
            width: 64,
            height: 48,
            resolution: Some(Resolution {
                horizontal: 300,
                vertical: 300,
            }),
            nodes: vec![
                caption,
                Node::Group(Group {
                    properties: Properties {
                        opacity: 0.75,
                        ..named("Caf\u{e9} group")
                    },
                    isolated: true,
                    nodes: vec![photo_layer, hidden],
                }),
                background,
            ],
        },
        merged: Cow::Owned(picture(64, 48, photo)),
        thumbnail: Cow::Owned(picture(64, 48, photo)),
    }
}

/// `project` written under [`LIMITS`].
pub(crate) fn written(project: &Project<'_>) -> Vec<u8> {
    atomos_openraster::write(project, &LIMITS)
        .unwrap_or_else(|error| panic!("written: {}", atomos_error::said(&error)))
}

/// `bytes` read under [`LIMITS`], or the test fails with why.
pub(crate) fn loaded(bytes: &[u8]) -> Loaded<'_> {
    read(bytes, &LIMITS).unwrap_or_else(|error| panic!("read: {}", atomos_error::said(&error)))
}

/// The bytes of a PNG's signature and its header's chunk: where a private
/// chunk goes in [`padded`].
const HEAD: usize = 8 + 12 + 13;

/// A PNG of one pixel of eight-bit grey with a private ancillary chunk
/// `zeRo` of `padding` zeros after its header -- a PNG every reader takes,
/// each CRC-32 summed -- as a stream that never holds the zeros, and its
/// length: what the project's reader must judge by its header before it
/// holds it.
pub(crate) fn padded(padding: u32) -> (impl Read, u64) {
    let png = grey(1, 1, |_, _| 0);
    let (head, rest) = png.split_at(HEAD);
    let zeros = [0; 1 << 12];
    let mut register = atomos_checksum::IEEE.update(!0, b"zeRo");
    let mut left = usize::try_from(padding).expect("a length");
    while left > 0 {
        let part = left.min(zeros.len());
        register = atomos_checksum::IEEE.update(register, &zeros[..part]);
        left -= part;
    }
    let mut before = head.to_vec();
    before.extend(padding.to_be_bytes());
    before.extend(b"zeRo");
    let mut after = (!register).to_be_bytes().to_vec();
    after.extend_from_slice(rest);
    let length = (before.len() + after.len()) as u64 + u64::from(padding);
    let stream = Cursor::new(before)
        .chain(std::io::repeat(0).take(u64::from(padding)))
        .chain(Cursor::new(after));
    (stream, length)
}

/// A project file of a layer for each of `layers`, one pixel each, beside
/// its composite `merged` and its `thumbnail`: every picture [`padded`] by
/// its figure and deflated where its flag says, the layers named
/// `data/<n>.png` in the stack's order and read first, written in the
/// order the writer writes a project.
pub(crate) fn padded_project(
    layers: &[(u32, bool)],
    merged: (u32, bool),
    thumbnail: (u32, bool),
) -> Vec<u8> {
    let nodes = (1..=layers.len())
        .map(|n| {
            Node::Layer(Layer {
                properties: named(&format!("{n}")),
                x: 0,
                y: 0,
                content: Files {
                    source: format!("data/{n}.png"),
                    extension: None,
                },
            })
        })
        .collect();
    let stack = atomos_openraster::stack::write(&Stack {
        width: 1,
        height: 1,
        resolution: None,
        nodes,
    })
    .unwrap_or_else(|error| panic!("a stack: {}", atomos_error::said(&error)));
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    let mut put = |name: &str, data: &mut dyn Read, size: u64, deflated: bool| {
        let header = Header {
            mtime: None,
            method: if deflated {
                Method::Deflated
            } else {
                Method::Stored
            },
            ..Header::file(name)
        };
        writer
            .put(&header, data, size)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
    };
    put("mimetype", &mut &b"image/openraster"[..], 16, false);
    put("stack.xml", &mut stack.as_bytes(), stack.len() as u64, true);
    let names = [
        "mergedimage.png".to_owned(),
        "Thumbnails/thumbnail.png".to_owned(),
    ]
    .into_iter()
    .chain((1..=layers.len()).map(|n| format!("data/{n}.png")));
    let pictures = [merged, thumbnail]
        .into_iter()
        .chain(layers.iter().copied());
    for (name, (padding, deflated)) in names.zip(pictures) {
        let (mut stream, length) = padded(padding);
        put(&name, &mut stream, length, deflated);
    }
    writer.finish().expect("finished").into_inner()
}
