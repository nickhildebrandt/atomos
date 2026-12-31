// SPDX-License-Identifier: Apache-2.0

//! The viewer held to RFC 6143 against a test's server, the far end of a
//! pair of sockets, which writes its messages by [`wire`]'s writer; and the
//! reader, the writer and the frame held to one another.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use proptest::prelude::{Strategy, any, prop_assert, prop_assert_eq, prop_oneof, proptest};
use proptest::test_runner::TestCaseError;

use super::wire::{self, Content, Malformed, Message, Part, Rectangle, Short};
use super::{Applied, Changed, Cursor, Error, Framebuffer, Screen};
use crate::screen::{Picture, Region};
use crate::timeout::Timeout;

/// The socket a test's viewer is said to be connected to.
const SOCKET: &str = "/run/machine/screen.sock";

/// The desktop's name a test's server says.
const NAME: &str = "QEMU (atomos-test)";

/// What `result` holds, or a panic that says its error whole after
/// `what`.
fn held<T, E: std::error::Error>(result: Result<T, E>, what: &str) -> T {
    result.unwrap_or_else(|error| panic!("{what}: {}", atomos_error::said(&error)))
}

/// What the viewer sent a test's server before its first request.
#[derive(Debug)]
pub(crate) struct Greeted {
    /// The version it said.
    pub(crate) version: [u8; 12],
    /// The security type it chose.
    pub(crate) security: [u8; 1],
    /// Its `ClientInit`.
    pub(crate) init: [u8; 1],
    /// Its `SetPixelFormat`.
    pub(crate) pixel_format: [u8; 20],
    /// Its `SetEncodings`.
    pub(crate) encodings: [u8; 16],
}

/// The far end of a viewer's connection, as QEMU's VNC server is.
struct Server {
    /// Its stream.
    stream: UnixStream,
}

impl Server {
    /// `message` sent, as [`wire::written`] writes it.
    fn send(&mut self, message: &Message<'_>) -> Result<(), std::io::Error> {
        let bytes = wire::written(message).map_err(std::io::Error::other)?;
        self.stream.write_all(&bytes)
    }

    /// The next `FramebufferUpdateRequest` the viewer sent, its ten bytes.
    fn request(&mut self) -> Result<[u8; 10], std::io::Error> {
        let mut request = [0; 10];
        self.stream.read_exact(&mut request)?;
        Ok(request)
    }
}

/// The server's side of the handshake of a frame `width` by `height`, as
/// QEMU greets a client, on any stream -- one a test's listener accepted
/// too: what the viewer sent in it.
pub(crate) fn greet(
    stream: &mut UnixStream,
    width: u16,
    height: u16,
) -> Result<Greeted, std::io::Error> {
    let mut greeted = Greeted {
        version: [0; 12],
        security: [0],
        init: [0],
        pixel_format: [0; 20],
        encodings: [0; 16],
    };
    stream.write_all(&wire::VERSION)?;
    // One security type, None.
    stream.write_all(&[1, wire::NONE])?;
    stream.read_exact(&mut greeted.version)?;
    stream.read_exact(&mut greeted.security)?;
    stream.write_all(&0_u32.to_be_bytes())?;
    stream.read_exact(&mut greeted.init)?;
    let mut init = Vec::new();
    init.extend(width.to_be_bytes());
    init.extend(height.to_be_bytes());
    // QEMU's own pixel format, which the viewer sets again.
    init.extend([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
    init.extend(u32::try_from(NAME.len()).unwrap_or(u32::MAX).to_be_bytes());
    init.extend(NAME.as_bytes());
    stream.write_all(&init)?;
    stream.read_exact(&mut greeted.pixel_format)?;
    stream.read_exact(&mut greeted.encodings)?;
    Ok(greeted)
}

/// What a test's server answers: what the viewer sent in its greeting,
/// and what the server's script answered.
type Answered<T> = JoinHandle<Result<(Greeted, T), std::io::Error>>;

/// A viewer greeted by a test's server of a frame `size` big, which then
/// runs `script` on its thread.
fn served<T: Send + 'static>(
    (width, height): (u16, u16),
    script: impl FnOnce(&mut Server) -> Result<T, std::io::Error> + Send + 'static,
) -> (Screen, Answered<T>) {
    let (client, mut stream) = held(UnixStream::pair(), "a pair of sockets");
    let server = std::thread::spawn(move || {
        let greeted = greet(&mut stream, width, height)?;
        let answered = script(&mut Server { stream })?;
        Ok((greeted, answered))
    });
    let viewer = held(
        Screen::over(client, Path::new(SOCKET), Timeout::Answer.duration()),
        "greeted",
    );
    (viewer, server)
}

/// What the server's thread answered, once it ended.
fn answered<T>(server: Answered<T>) -> (Greeted, T) {
    held(server.join().expect("the server's thread"), "the server")
}

/// What a viewer greeted by the bytes `sent`, written whole whatever it
/// sends and nothing after them, fails with.
fn refused(sent: Vec<u8>) -> Error {
    let (client, mut stream) = held(UnixStream::pair(), "a pair of sockets");
    let server = std::thread::spawn(move || {
        stream.write_all(&sent)?;
        stream.shutdown(std::net::Shutdown::Write)?;
        // Read until the viewer, refusing, closes.
        std::io::copy(&mut stream, &mut std::io::sink())
    });
    let error =
        Screen::over(client, Path::new(SOCKET), Timeout::Answer.duration()).expect_err("refused");
    held(server.join().expect("the server's thread"), "the server");
    error
}

/// A rectangle's place and size: its left column, its top row, its width
/// and its height.
pub(crate) type Tile = (u16, u16, u16, u16);

/// The pixels of `picture` in `tile`, as the viewer's pixel format lays
/// them out (RFC 6143 section 7.4): blue, green, red, and a fourth byte
/// unused, here 0xee.
fn raw(picture: &Picture, (x, y, width, height): Tile) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(usize::from(width) * usize::from(height) * 4);
    for row in usize::from(y)..usize::from(y) + usize::from(height) {
        for column in usize::from(x)..usize::from(x) + usize::from(width) {
            let [red, green, blue] = picture.pixels[row * picture.width + column];
            bytes.extend([blue, green, red, 0xee]);
        }
    }
    bytes
}

/// A picture `width` by `height` whose every pixel says where it is.
fn patterned(width: usize, height: usize) -> Picture {
    let pixels = (0..height)
        .flat_map(|row| {
            (0..width).map(move |column| {
                let block = (column / 256 + 8 * (row / 256)).to_le_bytes()[0];
                [column.to_le_bytes()[0], row.to_le_bytes()[0], block ^ 0x5a]
            })
        })
        .collect();
    Picture {
        width,
        height,
        pixels,
    }
}

/// A picture `width` by `height`, all of it `colour`.
pub(crate) fn coloured(width: usize, height: usize, colour: [u8; 3]) -> Picture {
    Picture {
        width,
        height,
        pixels: vec![colour; width * height],
    }
}

/// A frame cut at the columns `columns` and the rows `rows`, its edges
/// among them, in tiles row by row, every other row right to left.
fn tiled(columns: &[u16], rows: &[u16]) -> Vec<Tile> {
    let mut tiles = Vec::new();
    for (band, edges) in rows.windows(2).enumerate() {
        let mut row: Vec<Tile> = columns
            .windows(2)
            .map(|cut| (cut[0], edges[0], cut[1] - cut[0], edges[1] - edges[0]))
            .collect();
        if band % 2 == 1 {
            row.reverse();
        }
        tiles.extend(row);
    }
    tiles
}

/// A frame `width` by `height` cut in 30 tiles of uneven sizes, a column
/// and a row of one pixel among them.
fn uneven(width: u16, height: u16) -> Vec<Tile> {
    tiled(
        &[0, 1, 17, 333, 334, width - 5, width],
        &[0, 3, 64, 401, height - 1, height],
    )
}

/// The update of `tiles`, each Raw, its pixels in `data`.
fn update<'a>(tiles: &[Tile], data: &'a [Vec<u8>]) -> Message<'a> {
    Message::Update(
        tiles
            .iter()
            .zip(data)
            .map(|(&(x, y, width, height), pixels)| Rectangle {
                x,
                y,
                width,
                height,
                content: Content::Raw(pixels),
            })
            .collect(),
    )
}

/// The update of `picture` in `tiles`, written as the server writes it.
pub(crate) fn written(picture: &Picture, tiles: &[Tile]) -> Vec<u8> {
    let data: Vec<Vec<u8>> = tiles.iter().map(|&tile| raw(picture, tile)).collect();
    held(wire::written(&update(tiles, &data)), "an update")
}

#[test]
fn the_handshake_and_the_first_messages_are_laid_out_as_rfc_6143_lays_them_out() {
    // Requirement: the viewer speaks RFB 3.8, takes the security type
    // None, shares the desktop, and sets one pixel format and three
    // encodings before it asks for anything; it keeps the frame's size and
    // the desktop's name the server says. Technique: specification-based,
    // every byte the viewer sent. Oracle: RFC 6143's layouts, written out
    // here: ProtocolVersion (7.1.1), the security type chosen (7.1.2),
    // ClientInit (7.3.1), SetPixelFormat and its PIXEL_FORMAT (7.5.1, 7.4)
    // and SetEncodings (7.5.2) of Raw (0), DesktopSize (-223) and Cursor
    // (-239).
    let (viewer, server) = served((1280, 800), |_| Ok(()));
    assert_eq!(viewer.name(), NAME);
    assert_eq!(
        (viewer.picture().width, viewer.picture().height),
        (1280, 800)
    );
    assert!(viewer.picture().pixels.iter().all(|pixel| *pixel == [0; 3]));
    assert_eq!(viewer.cursor(), None);
    let (greeted, ()) = answered(server);
    assert_eq!(&greeted.version, b"RFB 003.008\n");
    assert_eq!(greeted.security, [1]);
    assert_eq!(greeted.init, [1]);
    assert_eq!(
        greeted.pixel_format,
        [
            0, 0, 0, 0, // SetPixelFormat, three bytes of padding
            32, 24, 0, 1, // bits a pixel, depth, big-endian no, true colour yes
            0, 255, 0, 255, 0, 255, // red's, green's and blue's largest values
            16, 8, 0, // red's, green's and blue's shifts
            0, 0, 0, // padding
        ]
    );
    assert_eq!(
        greeted.encodings,
        [
            2, 0, 0, 3, // SetEncodings, a byte of padding, three encodings
            0, 0, 0, 0, // Raw
            0xff, 0xff, 0xff, 0x21, // DesktopSize, -223
            0xff, 0xff, 0xff, 0x11, // Cursor, -239
        ]
    );
}

#[test]
fn a_pattern_sent_in_odd_tilings_is_read_back_pixel_for_pixel_at_two_screen_sizes() {
    // Requirement: every Raw rectangle's pixels land where it says, read in
    // the format the viewer set, its fourth byte unused, however the frame
    // is cut. Technique: two screen sizes, each cut in 30 rectangles of
    // uneven sizes -- a column and a row of one pixel among them -- sent
    // row by row, every other row right to left, in one update. Oracle:
    // the picture drawn, each pixel's value its place; and the request's
    // layout, RFC 6143 section 7.5.3.
    for (width, height) in [(1280_u16, 800_u16), (1920, 1080)] {
        let drawn = patterned(usize::from(width), usize::from(height));
        let bytes = written(&drawn, &uneven(width, height));
        let (mut viewer, server) = served((width, height), move |server| {
            let request = server.request()?;
            server.stream.write_all(&bytes)?;
            Ok(request)
        });
        let shown = held(viewer.shown(Timeout::Answer.duration()), "shown");
        assert!(
            *shown == drawn,
            "{:?} pixel(s) differ at {width} by {height}",
            shown.differing(&drawn, 0)
        );
        let (_, request) = answered(server);
        let (across, down) = (width.to_be_bytes(), height.to_be_bytes());
        assert_eq!(
            request,
            [3, 0, 0, 0, 0, 0, across[0], across[1], down[0], down[1]]
        );
    }
}

#[test]
fn every_picture_shown_is_one_whole_update_and_never_two_mixed() {
    // Requirement: a reader never sees half of an update: an update is
    // read whole before any pixel of it is drawn. Technique: frames of 1280
    // by 800, four megabytes each, which the socket hands over in many
    // reads, each one colour cut in 30 rectangles, two colours in turn;
    // behind each frame asked for, a second one unasked, as an update QEMU
    // had under way. Oracle: each frame is one colour, so a picture of two
    // is two frames mixed; and the frames come in the order sent.
    const COLOURS: [[u8; 3]; 2] = [[200, 30, 40], [10, 220, 90]];
    let frames = COLOURS.map(|colour| written(&coloured(1280, 800, colour), &uneven(1280, 800)));
    let (mut viewer, server) = served((1280, 800), move |server| {
        for _ in 0..3 {
            server.request()?;
            for frame in &frames {
                server.stream.write_all(frame)?;
            }
        }
        Ok(())
    });
    for index in 0..6 {
        let colour = COLOURS[index % 2];
        let shown = held(viewer.shown(Timeout::Answer.duration()), "shown");
        assert!(
            shown.pixels.iter().all(|pixel| *pixel == colour),
            "picture {index}: {} of it {colour:?}",
            shown.share_of(colour, 0)
        );
    }
    answered(server);
}

#[test]
fn a_change_is_answered_with_its_region_and_a_cursor_alone_ends_no_wait() {
    // Requirement: changed answers the next update that carries pixels --
    // how many differ from the frame before it, and the smallest region
    // that holds them -- and passes over an update of a cursor alone,
    // whose cursor it keeps; an update of the same pixels changes none.
    // Technique: partition (a cursor alone; a rectangle of which two pixels
    // differ; the same rectangle again). Oracle: the pixels drawn, counted
    // by hand.
    let (mut viewer, server) = served((64, 48), |server| {
        let first = server.request()?;
        let cursor = [0x10, 0x20, 0x30, 0, 0x40, 0x50, 0x60, 0];
        server.send(&Message::Update(vec![Rectangle {
            x: 1,
            y: 0,
            width: 2,
            height: 1,
            content: Content::Cursor {
                pixels: &cursor,
                mask: &[0b1000_0000],
            },
        }]))?;
        // 4 by 3 at (10, 20), black but at (11, 20) and (13, 22).
        let mut pixels = vec![0; 4 * 3 * 4];
        pixels[4..8].copy_from_slice(&[1, 2, 3, 0]);
        pixels[44..48].copy_from_slice(&[9, 9, 9, 0]);
        let drawn = Message::Update(vec![Rectangle {
            x: 10,
            y: 20,
            width: 4,
            height: 3,
            content: Content::Raw(&pixels),
        }]);
        server.send(&drawn)?;
        let second = server.request()?;
        server.send(&drawn)?;
        Ok([first, second])
    });
    let until = Instant::now() + Timeout::Answer.duration();
    assert_eq!(
        held(viewer.changed(until), "changed"),
        Some(Changed {
            count: 2,
            region: Some(Region {
                left: 11,
                top: 20,
                right: 13,
                bottom: 22
            }),
        })
    );
    assert_eq!(
        viewer.cursor(),
        Some(&Cursor {
            width: 2,
            height: 1,
            hotspot: (1, 0),
            pixels: vec![[0x30, 0x20, 0x10, 255], [0x60, 0x50, 0x40, 0]],
        })
    );
    assert_eq!(viewer.picture().pixels[20 * 64 + 11], [3, 2, 1]);
    assert_eq!(viewer.picture().pixels[22 * 64 + 13], [9, 9, 9]);
    assert_eq!(
        held(viewer.changed(until), "changed"),
        Some(Changed {
            count: 0,
            region: None
        })
    );
    let (_, requests) = answered(server);
    assert_eq!(requests, [[3, 1, 0, 0, 0, 0, 0, 64, 0, 48]; 2]);
}

#[test]
fn no_change_is_answered_once_the_deadline_has_passed() {
    // Requirement: changed answers none where its deadline passes before
    // an update comes, its request sent all the same, and the viewer reads
    // on after it. Technique: boundary (a deadline already passed), then
    // the update that comes after it. Oracle: the requests the server
    // read, and the one pixel the update drew.
    let (mut viewer, server) = served((8, 8), |server| {
        let first = server.request()?;
        let second = server.request()?;
        server.send(&update(&[(7, 7, 1, 1)], &[vec![255, 255, 255, 0]]))?;
        Ok([first, second])
    });
    assert_eq!(held(viewer.changed(Instant::now()), "changed"), None);
    let until = Instant::now() + Timeout::Answer.duration();
    assert_eq!(
        held(viewer.changed(until), "changed"),
        Some(Changed {
            count: 1,
            region: Some(Region::at(7, 7)),
        })
    );
    let (_, requests) = answered(server);
    assert_eq!(requests, [[3, 1, 0, 0, 0, 0, 0, 8, 0, 8]; 2]);
}

#[test]
fn a_desktop_size_changes_every_pixel_and_is_waited_past_until_the_frame_is_drawn() {
    // Requirement: a desktop size changes every pixel, of the frame black
    // of its new size, and the change is answered once the frame of that
    // size is drawn whole, asked for in its size; the black frame between
    // is never the frame. Technique: a frame 32 by 16 resized to 48 by 24,
    // then drawn whole. Oracle: RFC 6143 section 7.8.2; the count
    // `Picture::changed` says of pictures of two sizes; the requests'
    // layout (7.5.3).
    let (mut viewer, server) = served((32, 16), |server| {
        let first = server.request()?;
        server.send(&Message::Update(vec![Rectangle {
            x: 0,
            y: 0,
            width: 48,
            height: 24,
            content: Content::DesktopSize,
        }]))?;
        let second = server.request()?;
        server
            .stream
            .write_all(&written(&coloured(48, 24, [90, 80, 70]), &[(0, 0, 48, 24)]))?;
        Ok([first, second])
    });
    let until = Instant::now() + Timeout::Answer.duration();
    assert_eq!(
        held(viewer.changed(until), "changed"),
        Some(Changed {
            count: 48 * 24,
            region: Some(Region {
                left: 0,
                top: 0,
                right: 47,
                bottom: 23
            }),
        })
    );
    assert_eq!(*viewer.picture(), coloured(48, 24, [90, 80, 70]));
    let (_, requests) = answered(server);
    assert_eq!(
        requests,
        [
            [3, 1, 0, 0, 0, 0, 0, 32, 0, 16],
            [3, 0, 0, 0, 0, 0, 0, 48, 0, 24]
        ]
    );
}

#[test]
fn a_cursor_s_image_and_hotspot_are_taken_from_its_pixels_and_its_mask() {
    // Requirement: a cursor's pixel is shown where its mask's bit is set,
    // the high bit of each row's first byte its leftmost pixel, each row in
    // whole bytes; its hotspot is its rectangle's place; a cursor of no
    // pixel shows none. Technique: a cursor ten pixels wide, two bytes of
    // mask a row, bits past its width set. Oracle: RFC 6143 section 7.8.1,
    // the bits counted by hand.
    let mut frame = held(Framebuffer::new(4, 4), "a frame");
    let pixels: Vec<u8> = (0..20_u8)
        .flat_map(|index| [index, 100 + index, 200 - index, 0])
        .collect();
    // Row 0 shows columns 0, 2, 8 and 9; row 1, columns 0 to 7 and 9.
    let mask = [0b1010_0000, 0b1111_1111, 0b1111_1111, 0b0100_0000];
    let applied = held(
        frame.apply(&[Rectangle {
            x: 3,
            y: 1,
            width: 10,
            height: 2,
            content: Content::Cursor {
                pixels: &pixels,
                mask: &mask,
            },
        }]),
        "applied",
    );
    assert_eq!(
        applied,
        Applied {
            changed: None,
            whole: false,
            resized: false
        }
    );
    let shown: [&[u8]; 2] = [&[0, 2, 8, 9], &[0, 1, 2, 3, 4, 5, 6, 7, 9]];
    let expected = (0..20_u8)
        .map(|index| {
            let (row, column) = (usize::from(index / 10), index % 10);
            let alpha = if shown[row].contains(&column) { 255 } else { 0 };
            [200 - index, 100 + index, index, alpha]
        })
        .collect();
    assert_eq!(
        frame.cursor(),
        Some(&Cursor {
            width: 10,
            height: 2,
            hotspot: (3, 1),
            pixels: expected,
        })
    );
    held(
        frame.apply(&[Rectangle {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
            content: Content::Cursor {
                pixels: &[],
                mask: &[],
            },
        }]),
        "applied",
    );
    assert_eq!(frame.cursor(), None);
}

#[test]
fn a_rectangle_cut_short_by_a_server_that_closes_is_named_with_its_bytes() {
    // Requirement: a server that closes in the middle of a rectangle is an
    // error that names the rectangle and how many of its bytes came, never
    // a panic or a picture. Technique: error guessing (ten of the 64 bytes
    // of a Raw rectangle 4 by 4, the first of two). Oracle: the bytes sent.
    let (mut viewer, server) = served((8, 8), |server| {
        server.request()?;
        let mut bytes = vec![0, 0, 0, 2];
        // At (2, 1), 4 by 4, Raw.
        bytes.extend([0, 2, 0, 1, 0, 4, 0, 4, 0, 0, 0, 0]);
        bytes.extend([7; 10]);
        server.stream.write_all(&bytes)
    });
    let error = viewer
        .shown(Timeout::Answer.duration())
        .expect_err("cut short");
    let said = atomos_error::said(&error);
    let rectangle = Part::Rectangle {
        index: 1,
        count: 2,
        x: 2,
        y: 1,
        width: 4,
        height: 4,
        encoding: 0,
    };
    assert!(
        matches!(&error, Error::Closed { amid: Some(Short { part, have: 10, wanted: 64 }), .. } if *part == rectangle),
        "{said}"
    );
    assert!(
        said.ends_with(
            "closed the connection after 10 of the 64 bytes of rectangle 1 of 2 of a \
             FramebufferUpdate, Raw 4x4 at (2, 1)"
        ),
        "{said}"
    );
    answered(server);
}

#[test]
fn a_server_that_closes_between_messages_is_closed_with_nothing_cut() {
    // Requirement: a server that closes between two messages is an error
    // that says so and names no message. Technique: error guessing (a
    // request read, and the connection closed). Oracle: nothing was sent.
    let (mut viewer, server) = served((8, 8), |server| server.request().map(drop));
    let error = viewer
        .shown(Timeout::Answer.duration())
        .expect_err("closed");
    let said = atomos_error::said(&error);
    assert!(matches!(&error, Error::Closed { amid: None, .. }), "{said}");
    assert!(
        said.ends_with("screen.sock closed the connection"),
        "{said}"
    );
    answered(server);
}

#[test]
fn an_encoding_not_asked_for_is_refused_by_its_number() {
    // Requirement: a rectangle in an encoding the viewer did not ask for
    // is refused by its number before its bytes are read. Technique: error
    // guessing (Tight, 7, which QEMU speaks to a client that asks for it).
    // Oracle: RFC 6143 section 7.7's numbers.
    let (mut viewer, server) = served((8, 8), |server| {
        server.request()?;
        server
            .stream
            .write_all(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 7])
    });
    let error = viewer
        .shown(Timeout::Answer.duration())
        .expect_err("refused");
    let said = atomos_error::said(&error);
    assert!(
        matches!(
            &error,
            Error::Malformed {
                why: Malformed::Encoding {
                    index: 1,
                    encoding: 7
                },
                ..
            }
        ),
        "{said}"
    );
    assert!(
        said.ends_with("rectangle 1 of an update in the encoding 7, which was not asked for"),
        "{said}"
    );
    answered(server);
}

#[test]
fn a_rectangle_outside_the_frame_is_refused_and_the_frame_kept_as_it_was() {
    // Requirement: a Raw rectangle that does not lie wholly inside the
    // frame is refused, naming it and the frame, and no rectangle of its
    // update is drawn. Technique: boundary (a rectangle 4 by 4 at column 6
    // of a frame 8 wide, behind one that fits). Oracle: the frame's size.
    let (mut viewer, server) = served((8, 8), |server| {
        server.request()?;
        let inside = vec![255; 2 * 2 * 4];
        let outside = vec![255; 4 * 4 * 4];
        server.send(&update(&[(0, 0, 2, 2), (6, 0, 4, 4)], &[inside, outside]))
    });
    let error = viewer
        .shown(Timeout::Answer.duration())
        .expect_err("refused");
    let said = atomos_error::said(&error);
    assert!(
        matches!(
            &error,
            Error::Malformed {
                why: Malformed::Outside {
                    index: 2,
                    x: 6,
                    y: 0,
                    width: 4,
                    height: 4,
                    frame_width: 8,
                    frame_height: 8
                },
                ..
            }
        ),
        "{said}"
    );
    assert_eq!(*viewer.picture(), coloured(8, 8, [0; 3]));
    answered(server);
}

#[test]
fn a_server_of_another_version_is_refused_with_what_it_said() {
    // Requirement: the viewer speaks RFB 3.8 alone, and a server that says
    // another version is refused with what it said. Technique: partition
    // (3.3, the oldest; 3.8 cut short). Oracle: RFC 6143 section 7.1.1.
    let error = refused(b"RFB 003.003\n".to_vec());
    assert!(
        matches!(&error, Error::Version { said, .. } if said == "RFB 003.003\n"),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(b"RFB 003".to_vec());
    assert!(
        matches!(
            &error,
            Error::Unfinished {
                step: "the protocol version",
                have: 7,
                wanted: 12,
                ..
            }
        ),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_server_without_the_security_type_none_is_refused_with_what_it_offers() {
    // Requirement: the viewer takes the security type None alone, and a
    // server that does not offer it is refused with the types it offers.
    // Technique: error guessing (VNC Authentication, 2, and Tight, 16).
    // Oracle: RFC 6143 section 7.1.2.
    let mut sent = wire::VERSION.to_vec();
    sent.extend([2, 2, 16]);
    let error = refused(sent);
    assert!(
        matches!(&error, Error::Unsecured { offered, .. } if *offered == [2, 16]),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_server_that_refuses_is_refused_with_its_reason() {
    // Requirement: a server that refuses the connection is refused with
    // the reason it gives. Technique: partition (no security type at all;
    // a security result of failure). Oracle: RFC 6143 sections 7.1.2 and
    // 7.1.3.
    let reason = b"too many authentication failures";
    let said = |sent: &[u8]| {
        let mut sent = sent.to_vec();
        sent.extend(
            u32::try_from(reason.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        sent.extend(reason);
        sent
    };
    let mut offered_none = wire::VERSION.to_vec();
    offered_none.push(0);
    let mut failed = wire::VERSION.to_vec();
    failed.extend([1, wire::NONE, 0, 0, 0, 1]);
    for sent in [said(&offered_none), said(&failed)] {
        let error = refused(sent);
        assert!(
            matches!(&error, Error::Refused { reason, .. } if reason == "too many authentication failures"),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_length_past_its_bound_is_refused_before_its_bytes_arrive() {
    // Requirement: a length past its bound is refused as soon as it is
    // read, and one at its bound waits for its bytes. Technique: boundary
    // (a text of 1 MiB and one byte more; a side of 8192 and 8193; a
    // cursor of 8192 by 8192, whose mask passes an update's bound) and
    // error guessing (a message type no server sends). Oracle: the bounds'
    // documentation.
    let text = |length: u32| {
        let mut bytes = vec![3, 0, 0, 0];
        bytes.extend(length.to_be_bytes());
        bytes
    };
    assert_eq!(wire::read(&text(1 << 20)), Ok(None));
    assert_eq!(
        wire::short(&text(1 << 20)),
        Some(Short {
            part: Part::Text,
            have: 0,
            wanted: 1 << 20
        })
    );
    assert_eq!(
        wire::read(&text((1 << 20) + 1)),
        Err(Malformed::Text {
            length: (1 << 20) + 1
        })
    );
    let rectangle = |width: u16, height: u16, encoding: i32| {
        let mut bytes = vec![0, 0, 0, 1, 0, 0, 0, 0];
        bytes.extend(width.to_be_bytes());
        bytes.extend(height.to_be_bytes());
        bytes.extend(encoding.to_be_bytes());
        bytes
    };
    assert_eq!(wire::read(&rectangle(8192, 8192, wire::RAW)), Ok(None));
    assert_eq!(
        wire::read(&rectangle(8193, 1, wire::RAW)),
        Err(Malformed::Oversized {
            index: 1,
            width: 8193,
            height: 1
        })
    );
    assert_eq!(
        wire::read(&rectangle(8192, 8192, wire::CURSOR)),
        Err(Malformed::Overfull { index: 1 })
    );
    assert_eq!(wire::read(&[4]), Err(Malformed::Kind { kind: 4 }));
}

#[test]
fn messages_passed_over_and_an_update_past_the_buffer_s_end_are_read_in_turn() {
    // Requirement: a SetColourMapEntries, a Bell and a ServerCutText are
    // read and passed over; an update that draws less than the whole frame
    // is followed by a request for the whole frame again; and an update
    // that begins behind messages already taken and ends past the
    // mebibyte read so far is read whole, the bytes not yet taken moved to
    // the buffer's start. Technique: scenario: the three messages, an
    // update of a tile 2 by 2 and the first 100 bytes of an update of the
    // whole of a frame 512 by 512 -- a mebibyte and 16 bytes -- written in
    // one write, which one read of a Unix socket takes whole, and the rest
    // of the update after. Oracle: the frame the last update drew; the
    // requests' layout, RFC 6143 section 7.5.3.
    let drawn = coloured(512, 512, [40, 50, 60]);
    let whole = written(&drawn, &[(0, 0, 512, 512)]);
    let (mut viewer, server) = served((512, 512), move |server| {
        let first = server.request()?;
        let entries = [0xff; 12];
        let mut bytes = Vec::new();
        for message in [
            Message::Colours {
                first: 16,
                entries: &entries,
            },
            Message::Bell,
            Message::CutText(b"copied"),
        ] {
            bytes.extend(wire::written(&message).map_err(std::io::Error::other)?);
        }
        bytes.extend(written(&coloured(512, 512, [1, 2, 3]), &[(0, 0, 2, 2)]));
        bytes.extend(&whole[..100]);
        server.stream.write_all(&bytes)?;
        server.stream.write_all(&whole[100..])?;
        let second = server.request()?;
        Ok([first, second])
    });
    let shown = held(viewer.shown(Timeout::Answer.duration()), "shown");
    assert!(
        *shown == drawn,
        "{:?} pixel(s) differ",
        shown.differing(&drawn, 0)
    );
    let (_, requests) = answered(server);
    assert_eq!(requests, [[3, 0, 0, 0, 0, 0, 2, 0, 2, 0]; 2]);
}

#[test]
fn a_patience_already_spent_is_said_with_the_step_it_was_spent_on() {
    // Requirement: a viewer whose patience is spent before the server's
    // greeting, or before an update of the whole frame, says what it
    // waited for and how long. Technique: boundary (a patience of none, on
    // a connection the server keeps open). Oracle: the steps' names in the
    // viewer's code; the request the server read.
    let (client, _kept) = held(UnixStream::pair(), "a pair of sockets");
    let error = Screen::over(client, Path::new(SOCKET), Duration::ZERO).expect_err("unanswered");
    assert_eq!(
        error.to_string(),
        "the VNC server at /run/machine/screen.sock sent no the protocol version within 0ns"
    );
    let (mut viewer, server) = served((8, 8), Server::request);
    let error = viewer.shown(Duration::ZERO).expect_err("unanswered");
    assert_eq!(
        error.to_string(),
        "the VNC server at /run/machine/screen.sock sent no update of the whole frame within 0ns"
    );
    let (_, request) = answered(server);
    assert_eq!(request, [3, 0, 0, 0, 0, 0, 0, 8, 0, 8]);
}

#[test]
fn a_greeting_past_its_bounds_is_refused_as_soon_as_their_length_is_read() {
    // Requirement: a frame with a side past 8192, and a reason past a
    // mebibyte, are refused as malformed as soon as the length that says
    // them is read. Technique: boundary (a frame 8193 by 1; a reason of 1
    // MiB and one byte). Oracle: the bounds' documentation; RFC 6143
    // sections 7.1.2 and 7.3.2.
    let mut wide = wire::VERSION.to_vec();
    wide.extend([1, wire::NONE, 0, 0, 0, 0]);
    wide.extend(8193_u16.to_be_bytes());
    wide.extend(1_u16.to_be_bytes());
    let mut long = wire::VERSION.to_vec();
    long.push(0);
    long.extend(((1_u32 << 20) + 1).to_be_bytes());
    for (sent, wanted) in [
        (
            wide,
            Malformed::Frame {
                width: 8193,
                height: 1,
            },
        ),
        (
            long,
            Malformed::Text {
                length: (1 << 20) + 1,
            },
        ),
    ] {
        match refused(sent) {
            Error::Malformed { why, .. } => assert_eq!(why, wanted),
            other => panic!("{}", atomos_error::said(&other)),
        }
    }
}

#[test]
fn a_connection_the_system_fails_is_a_socket_error_with_what_it_said() {
    // Requirement: a read or a write the system refuses is an error of the
    // socket with what the system said, never a close or a panic.
    // Technique: error guessing: a server that closes with its request
    // read but its first byte (the read is reset), and one that shut its
    // connection down both ways before a request is sent (the write's pipe
    // is broken) -- shut down rather than closed, which a process another
    // test forks at that moment would hold off. Oracle: Linux's errors of
    // a Unix stream socket, ECONNRESET to a peer of one closed with bytes
    // unread and EPIPE to a write to a peer shut down.
    let (mut viewer, server) = served((8, 8), |server| {
        let mut first = [0; 1];
        server.stream.read_exact(&mut first)?;
        Ok(first)
    });
    let error = viewer.shown(Timeout::Answer.duration()).expect_err("reset");
    assert_eq!(
        error.to_string(),
        "the VNC server's socket /run/machine/screen.sock: Connection reset by peer (os error 104)"
    );
    let (_, first) = answered(server);
    assert_eq!(first, [3]);
    let (mut viewer, server) = served((8, 8), |server| {
        server.stream.shutdown(std::net::Shutdown::Both)
    });
    answered(server);
    let error = viewer
        .shown(Timeout::Answer.duration())
        .expect_err("broken");
    assert_eq!(
        error.to_string(),
        "the VNC server's socket /run/machine/screen.sock: Broken pipe (os error 32)"
    );
}

#[test]
fn a_viewer_is_debugged_as_its_socket_its_frame_and_its_name() {
    // Requirement: a viewer's debug form says its socket, the bytes it
    // read and has not taken, its frame's size and cursor, and the
    // desktop's name, and none of the frame's pixels. Technique:
    // specification-based (a viewer greeted, nothing sent after).
    // Oracle: the debug forms written out here.
    let (viewer, server) = served((8, 8), |_| Ok(()));
    assert_eq!(
        format!("{viewer:?}"),
        "Screen { connection: Connection { socket: \"/run/machine/screen.sock\", waiting: 0, .. \
         }, frame: Framebuffer { width: 8, height: 8, cursor: None, .. }, name: \"QEMU \
         (atomos-test)\" }"
    );
    answered(server);
}

#[test]
fn a_frame_refuses_what_no_server_may_send_and_stays_as_it_was() {
    // Requirement: a frame with a side past 8192 is not made; an update
    // with a rectangle after its desktop size, or with a rectangle whose
    // bytes are not what its size needs, is refused naming the rectangle,
    // and the frame and its cursor stay as they were. Technique: boundary
    // (8193) and error guessing (a Raw rectangle behind a desktop size; a
    // pixel of three bytes). Oracle: RFC 6143 section 7.8.2, the bytes
    // counted by hand, the cursor sent before.
    assert_eq!(
        Framebuffer::new(8193, 1).err(),
        Some(Malformed::Frame {
            width: 8193,
            height: 1
        })
    );
    let mut frame = held(Framebuffer::new(4, 4), "a frame");
    held(
        frame.apply(&[Rectangle {
            x: 3,
            y: 1,
            width: 1,
            height: 1,
            content: Content::Cursor {
                pixels: &[1, 2, 3, 0],
                mask: &[0x80],
            },
        }]),
        "a cursor",
    );
    let pixel = [9, 9, 9, 0];
    let resized_then_drawn = [
        Rectangle {
            x: 0,
            y: 0,
            width: 2,
            height: 2,
            content: Content::DesktopSize,
        },
        Rectangle {
            x: 0,
            y: 0,
            width: 1,
            height: 1,
            content: Content::Raw(&pixel),
        },
    ];
    assert_eq!(
        frame.apply(&resized_then_drawn),
        Err(Malformed::AfterResize { index: 2 })
    );
    let short = [Rectangle {
        x: 0,
        y: 0,
        width: 1,
        height: 1,
        content: Content::Raw(&pixel[..3]),
    }];
    assert_eq!(
        frame.apply(&short),
        Err(Malformed::Length {
            index: 1,
            have: 3,
            wanted: 4
        })
    );
    assert_eq!(*frame.picture(), coloured(4, 4, [0; 3]));
    assert_eq!(
        format!("{frame:?}"),
        "Framebuffer { width: 4, height: 4, cursor: Some((3, 1)), .. }"
    );
}

#[test]
fn a_frame_of_no_pixel_resized_to_its_own_size_changes_none_and_is_whole() {
    // Requirement: a desktop size of the frame's own size changes the
    // pixels that were not black -- of a frame of no pixel, none -- and
    // leaves a frame of no pixel whole. Technique: boundary (0 by 0).
    // Oracle: a frame of no pixel has none to change or to draw.
    let mut frame = held(Framebuffer::new(0, 0), "a frame");
    assert_eq!(
        frame.apply(&[Rectangle {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
            content: Content::DesktopSize,
        }]),
        Ok(Applied {
            changed: Some(Changed {
                count: 0,
                region: None
            }),
            whole: true,
            resized: true
        })
    );
}

#[test]
fn colours_a_bell_and_a_cut_text_read_back_as_written_and_their_cuts_are_named() {
    // Requirement: a SetColourMapEntries, a Bell and a ServerCutText are
    // written as RFC 6143 lays them out and read back as themselves, and
    // where bytes end in the head of a message or in its body, that is
    // named with how many of its bytes there are. Technique:
    // specification-based, every byte; a cut in each message's head and
    // in its body, and in an update's head and a rectangle's. Oracle: RFC
    // 6143 sections 7.6.1 to 7.6.4, written out here.
    let cut = |bytes: &[u8]| wire::short(bytes).map(|short| (short, short.to_string()));
    let entries: Vec<u8> = (1..=12).collect();
    let colours = Message::Colours {
        first: 7,
        entries: &entries,
    };
    let bytes = held(wire::written(&colours), "colours");
    assert_eq!(
        bytes,
        [1, 0, 0, 7, 0, 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]
    );
    assert_eq!(wire::read(&bytes), Ok(Some((colours, 18))));
    assert_eq!(
        cut(&bytes[..3]),
        Some((
            Short {
                part: Part::Head { kind: 1 },
                have: 3,
                wanted: 6
            },
            "3 of the 6 bytes of the head of a SetColourMapEntries".to_owned()
        ))
    );
    assert_eq!(
        cut(&bytes[..10]),
        Some((
            Short {
                part: Part::Colours,
                have: 4,
                wanted: 12
            },
            "4 of the 12 bytes of the colours of a SetColourMapEntries".to_owned()
        ))
    );
    assert_eq!(held(wire::written(&Message::Bell), "a bell"), [2]);
    assert_eq!(wire::read(&[2, 3]), Ok(Some((Message::Bell, 1))));
    let bytes = held(wire::written(&Message::CutText(b"copied")), "a cut text");
    assert_eq!(bytes, *b"\x03\x00\x00\x00\x00\x00\x00\x06copied");
    assert_eq!(
        wire::read(&bytes),
        Ok(Some((Message::CutText(b"copied"), 14)))
    );
    assert_eq!(
        cut(&bytes[..5]),
        Some((
            Short {
                part: Part::Head { kind: 3 },
                have: 5,
                wanted: 8
            },
            "5 of the 8 bytes of the head of a ServerCutText".to_owned()
        ))
    );
    assert_eq!(
        cut(&bytes[..10]),
        Some((
            Short {
                part: Part::Text,
                have: 2,
                wanted: 6
            },
            "2 of the 6 bytes of the text of a ServerCutText".to_owned()
        ))
    );
    assert_eq!(
        cut(&[0, 0]),
        Some((
            Short {
                part: Part::Head { kind: 0 },
                have: 2,
                wanted: 4
            },
            "2 of the 4 bytes of the head of a FramebufferUpdate".to_owned()
        ))
    );
    assert_eq!(
        cut(&[0, 0, 0, 2, 0, 0, 0]),
        Some((
            Short {
                part: Part::RectangleHead { index: 1, count: 2 },
                have: 3,
                wanted: 12
            },
            "3 of the 12 bytes of the head of rectangle 1 of 2 of a FramebufferUpdate".to_owned()
        ))
    );
}

#[test]
fn every_part_of_a_server_s_message_is_named_as_rfc_6143_names_it() {
    // Requirement: a part of a message is named by its message type's
    // name, and a rectangle by its encoding's, as RFC 6143 names them; a
    // type or an encoding the viewer did not ask for is said to be one.
    // Technique: partition (a Bell, a type RFB 3.8 does not define;
    // DesktopSize, Cursor and an encoding not asked for). Oracle: RFC 6143
    // sections 7.6, 7.7 and 7.8.
    let rectangle = |encoding: i32| Part::Rectangle {
        index: 2,
        count: 3,
        x: 1,
        y: 2,
        width: 8,
        height: 6,
        encoding,
    };
    let named = [
        (Part::Head { kind: 2 }, "the head of a Bell"),
        (
            Part::Head { kind: 9 },
            "the head of a message of no type RFB 3.8 defines",
        ),
        (
            rectangle(wire::DESKTOP_SIZE),
            "rectangle 2 of 3 of a FramebufferUpdate, DesktopSize 8x6 at (1, 2)",
        ),
        (
            rectangle(wire::CURSOR),
            "rectangle 2 of 3 of a FramebufferUpdate, Cursor 8x6 at (1, 2)",
        ),
        (
            rectangle(16),
            "rectangle 2 of 3 of a FramebufferUpdate, an encoding not asked for 8x6 at (1, 2)",
        ),
    ];
    for (part, name) in named {
        assert_eq!(part.to_string(), name);
    }
}

#[test]
fn the_writer_refuses_what_no_reader_would_read_back() {
    // Requirement: the writer writes nothing a reader would refuse or read
    // as another message: colours not six bytes each, a text past a
    // mebibyte, a rectangle whose bytes its size does not need, more
    // rectangles than an update's count holds, an update past 256 MiB.
    // Technique: boundary (seven bytes of colours; a text of 1 MiB and one
    // byte; 65,536 rectangles; two Raw rectangles of 8192 by 8192, the
    // first at the bound, the second past it). Oracle: the bounds'
    // documentation; RFC 6143's widths of a count and a length.
    assert_eq!(
        wire::written(&Message::Colours {
            first: 0,
            entries: &[0; 7]
        }),
        Err(Malformed::Colours { bytes: 7 })
    );
    let text = vec![b'a'; (1 << 20) + 1];
    assert_eq!(
        wire::written(&Message::CutText(&text)),
        Err(Malformed::Text {
            length: (1 << 20) + 1
        })
    );
    let pixel = [0; 3];
    let short = Rectangle {
        x: 0,
        y: 0,
        width: 1,
        height: 1,
        content: Content::Raw(&pixel),
    };
    assert_eq!(
        wire::written(&Message::Update(vec![short])),
        Err(Malformed::Length {
            index: 1,
            have: 3,
            wanted: 4
        })
    );
    let resized = Rectangle {
        content: Content::DesktopSize,
        ..short
    };
    assert_eq!(
        wire::written(&Message::Update(vec![resized; 65_536])),
        Err(Malformed::Rectangles { count: 65_536 })
    );
    // Zeroed and never written, nor read: its pages are never touched.
    let largest = vec![0_u8; 4 * 8192 * 8192];
    let side = Rectangle {
        x: 0,
        y: 0,
        width: 8192,
        height: 8192,
        content: Content::Raw(&largest),
    };
    assert_eq!(
        wire::written(&Message::Update(vec![side, side])),
        Err(Malformed::Overfull { index: 2 })
    );
}

/// A rectangle drawn for a frame of any size: where and how big as
/// numbers the frame's size bounds, and what it carries.
#[derive(Debug, Clone)]
enum Drawn {
    /// Raw pixels: where, how big, and the seed of their values.
    Raw {
        /// Its place, bounded by the frame's size.
        at: (u16, u16),
        /// Its size, bounded by what is left of the frame.
        size: (u16, u16),
        /// The seed of its bytes.
        seed: u8,
    },
    /// A cursor.
    Cursor {
        /// Its size.
        size: (u16, u16),
        /// Its hotspot.
        hotspot: (u16, u16),
        /// The seed of its bytes.
        seed: u8,
    },
}

/// An update drawn: its rectangles, then a desktop size, where it has one.
type Drawing = (Vec<Drawn>, Option<(u16, u16)>);

/// Updates drawn.
fn drawing() -> impl Strategy<Value = Drawing> {
    let drawn = prop_oneof![
        (any::<(u16, u16)>(), any::<(u16, u16)>(), any::<u8>())
            .prop_map(|(at, size, seed)| Drawn::Raw { at, size, seed }),
        ((0_u16..=10, 0_u16..=3), any::<(u16, u16)>(), any::<u8>()).prop_map(
            |(size, hotspot, seed)| Drawn::Cursor {
                size,
                hotspot,
                seed
            }
        ),
    ];
    (
        proptest::collection::vec(drawn, 0..=4),
        proptest::option::of((1_u16..=8, 1_u16..=8)),
    )
}

/// A rectangle's head and bytes, owned.
#[derive(Debug)]
struct Made {
    /// Its place and size.
    tile: Tile,
    /// Its encoding.
    encoding: i32,
    /// Its pixels.
    pixels: Vec<u8>,
    /// Its mask, a cursor's.
    mask: Vec<u8>,
}

impl Made {
    /// The rectangle, its bytes borrowed.
    fn rectangle(&self) -> Rectangle<'_> {
        let (x, y, width, height) = self.tile;
        let content = match self.encoding {
            wire::RAW => Content::Raw(&self.pixels),
            wire::CURSOR => Content::Cursor {
                pixels: &self.pixels,
                mask: &self.mask,
            },
            _ => Content::DesktopSize,
        };
        Rectangle {
            x,
            y,
            width,
            height,
            content,
        }
    }
}

/// `count` bytes of a rectangle seeded `seed`: each 0, 120 or 240, and
/// all of them 0 -- the frame's black -- for a seed of four.
fn bytes(seed: u8, count: usize) -> Vec<u8> {
    (0..count)
        .map(|index| {
            if seed % 4 == 0 {
                0
            } else {
                [0, 120, 240][(usize::from(seed) + index) % 3]
            }
        })
        .collect()
}

/// The rectangles of `drawing` in a frame `width` by `height`.
fn made((drawn, resized): &Drawing, (width, height): (u16, u16)) -> Vec<Made> {
    let mut made: Vec<Made> = drawn
        .iter()
        .map(|drawn| match *drawn {
            Drawn::Raw { at, size, seed } => {
                let (left, top) = (at.0 % (width + 1), at.1 % (height + 1));
                let (wide, tall) = (size.0 % (width - left + 1), size.1 % (height - top + 1));
                Made {
                    tile: (left, top, wide, tall),
                    encoding: wire::RAW,
                    pixels: bytes(seed, usize::from(wide) * usize::from(tall) * 4),
                    mask: Vec::new(),
                }
            }
            Drawn::Cursor {
                size: (wide, tall),
                hotspot,
                seed,
            } => Made {
                tile: (hotspot.0, hotspot.1, wide, tall),
                encoding: wire::CURSOR,
                pixels: bytes(seed, usize::from(wide) * usize::from(tall) * 4),
                mask: bytes(
                    seed.wrapping_add(1),
                    usize::from(wide).div_ceil(8) * usize::from(tall),
                ),
            },
        })
        .collect();
    if let Some((wide, tall)) = *resized {
        made.push(Made {
            tile: (0, 0, wide, tall),
            encoding: wire::DESKTOP_SIZE,
            pixels: Vec::new(),
            mask: Vec::new(),
        });
    }
    made
}

proptest! {
    #![proptest_config(crate::properties::configuration())]
    #[test]
    fn updates_written_and_read_back_apply_as_the_updates_themselves(
        size in (1_u16..=8, 1_u16..=8),
        drawings in proptest::collection::vec(drawing(), 1..=4),
    ) {
        // Requirement: an update written by the writer reads back as
        // itself, a byte short of it reads as no message yet, and what is
        // read applies to the frame as the update itself does; what an
        // update changed is what changed between the frames. Technique:
        // property over sequences of well-formed updates: Raw rectangles
        // anywhere in the frame, of no pixel too, cursors, a desktop size
        // last. Oracle: the updates applied as made; `Picture::changed`
        // between the frame before and after each.
        let mut direct = held(Framebuffer::new(size.0, size.1), "a frame");
        let mut again = held(Framebuffer::new(size.0, size.1), "a frame");
        for drawing in &drawings {
            let parts = made(drawing, direct.size());
            let rectangles: Vec<Rectangle<'_>> = parts.iter().map(Made::rectangle).collect();
            let before = direct.picture().clone();
            let applied = held(direct.apply(&rectangles), "applied");
            prop_assert_eq!(
                applied.changed.and_then(|changed| changed.region.map(|region| (changed.count, region))),
                before.changed(direct.picture())
            );
            prop_assert_eq!(
                applied.changed.is_some(),
                parts.iter().any(|part| part.encoding != wire::CURSOR)
            );
            let message = Message::Update(rectangles);
            let bytes = held(wire::written(&message), "written");
            let cut = &bytes[..bytes.len() - 1];
            prop_assert_eq!(wire::read(cut), Ok(None));
            let short = wire::short(cut);
            prop_assert!(short.is_some_and(|short| short.have < short.wanted), "{:?}", short);
            match wire::read(&bytes) {
                Ok(Some((Message::Update(read), length))) => {
                    prop_assert_eq!(length, bytes.len());
                    prop_assert_eq!(&Message::Update(read.clone()), &message);
                    prop_assert_eq!(held(again.apply(&read), "applied again"), applied);
                }
                other => return Err(TestCaseError::fail(format!("read back as {other:?}"))),
            }
            prop_assert_eq!(again.picture(), direct.picture());
            prop_assert_eq!(again.cursor(), direct.cursor());
        }
    }
}
