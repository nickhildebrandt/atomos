// SPDX-License-Identifier: Apache-2.0

//! A VNC server's messages as the test kit's viewer reads them off QEMU's
//! socket (`atomos_testkit::rfb`, RFC 6143's RFB 3.8; §7: every parser
//! boundary): message by message from the first byte -- updates of Raw,
//! `DesktopSize` and Cursor rectangles, colours, bells and cut texts -- each
//! whole message, a message not yet whole, or why it is malformed; never a
//! panic. The first four bytes are a frame's width and height, each at
//! most 64 pixels, and each update read is applied to that frame: whole or
//! not at all, its change counted within the frame, its pixels the frame's
//! size. What is read is written again by the writer and read back as
//! itself; bytes that end inside a message say where.
//!
//! Checksums: none.

use atomos_testkit::rfb::Framebuffer;
use atomos_testkit::rfb::wire::{self, Content, Message};

/// The longest side of the target's frame, and of a desktop size it
/// applies: small, so that no input's frame costs more than its bytes.
const SIDE: u16 = 64;

/// One run: the frame's size from the first four bytes, then the rest read
/// as a server's messages, each update applied to the frame.
fn exercise(data: &[u8]) {
    let Some((size, mut stream)) = data.split_first_chunk::<4>() else {
        return;
    };
    let width = u16::from_be_bytes([size[0], size[1]]) % (SIDE + 1);
    let height = u16::from_be_bytes([size[2], size[3]]) % (SIDE + 1);
    let mut frame = Framebuffer::new(width, height).expect("a frame of at most 64 by 64");
    loop {
        let (message, length) = match wire::read(stream) {
            Ok(Some(read)) => read,
            Ok(None) => {
                let short = wire::short(stream);
                assert_eq!(short.is_some(), !stream.is_empty(), "{short:?}");
                assert!(
                    short.is_none_or(|short| short.have < short.wanted),
                    "{short:?}"
                );
                return;
            }
            Err(_) => return,
        };
        assert!(
            length > 0 && length <= stream.len(),
            "{length} of {}",
            stream.len()
        );
        let written = wire::written(&message).expect("what was read is written again");
        assert_eq!(
            wire::read(&written),
            Ok(Some((message.clone(), written.len())))
        );
        if let Message::Update(rectangles) = &message {
            applied(&mut frame, rectangles);
        }
        stream = &stream[length..];
    }
}

/// `rectangles` applied to `frame`, unless a desktop size among them is
/// larger than [`SIDE`]: the frame changed whole or not at all.
fn applied(frame: &mut Framebuffer, rectangles: &[wire::Rectangle<'_>]) {
    let larger = rectangles.iter().any(|rectangle| {
        matches!(rectangle.content, Content::DesktopSize)
            && (rectangle.width > SIDE || rectangle.height > SIDE)
    });
    if larger {
        return;
    }
    let (picture, cursor) = (frame.picture().clone(), frame.cursor().cloned());
    match frame.apply(rectangles) {
        Ok(applied) => {
            let after = frame.picture();
            assert_eq!(after.pixels.len(), after.width * after.height);
            if let Some(changed) = applied.changed {
                assert_eq!(changed.count == 0, changed.region.is_none(), "{changed:?}");
                if let Some(region) = changed.region {
                    let width = after.width.max(picture.width);
                    let height = after.height.max(picture.height);
                    assert!(region.right < width && region.bottom < height, "{region}");
                    assert!(changed.count <= width * height, "{changed:?}");
                }
            }
            if let Some(cursor) = frame.cursor() {
                assert_eq!(cursor.pixels.len(), cursor.width * cursor.height);
            }
        }
        Err(_) => {
            assert!(*frame.picture() == picture, "a refused update drew");
            assert!(
                frame.cursor().cloned() == cursor,
                "a refused update set the cursor"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
