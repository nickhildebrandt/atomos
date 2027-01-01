// SPDX-License-Identifier: Apache-2.0

//! The seam through the crate's public surface, as the surface and the
//! engine host use it: a pair, the greeting's steps each way, a command
//! and an event with a sealed memory file beside it, and the end of the
//! seam.

use std::os::fd::AsFd;

use atomos_confinement::sealed;
use atomos_web_protocol::wire::{Personal, SealedFile};
use atomos_web_protocol::{Command, Event, FaviconChanged, Load, Transition, seam};

/// Verifies: REQ-WEBPROTOCOL-6, REQ-WEBPROTOCOL-7, REQ-WEBPROTOCOL-9. Technique: state-transition. Oracle: specification.
/// The surface greets, the engine host answers, a command goes one way
/// and an event with a favicon in a sealed memory file the other; when the
/// surface's end goes, the engine host's reads the end.
#[test]
fn a_seam_greets_carries_a_message_each_way_and_ends() {
    let (surface, engine) = seam::pair().expect("a pair");
    surface.send_hello(None).expect("sent");
    let engine_side = std::thread::spawn(move || {
        let display = engine.read_hello().expect("read");
        assert!(display.is_none(), "no display was sent");
        engine.send_hello("159.0.8154.112").expect("sent");
        let load = engine.receive().expect("received").expect("a command");
        let favicon = sealed::sealed("favicon", b"\x89PNG").expect("sealed");
        engine
            .send(
                &Event::FaviconChanged(FaviconChanged {
                    tab: 1,
                    picture: Some(SealedFile(0)),
                }),
                &[favicon.as_fd()],
            )
            .expect("sent");
        let end = engine.receive().expect("the end");
        (load.message, end.is_none())
    });
    assert_eq!(surface.read_hello().expect("read"), "159.0.8154.112");
    let load = Load {
        tab: 1,
        url: Personal::new("https://example.org/".to_owned()),
        transition: Transition::Typed,
    };
    surface
        .send(&Command::Load(load.clone()), &[])
        .expect("sent");
    let event = surface.receive().expect("received").expect("an event");
    assert_eq!(
        event.message,
        Event::FaviconChanged(FaviconChanged {
            tab: 1,
            picture: Some(SealedFile(0)),
        })
    );
    let [picture] = <[_; 1]>::try_from(event.descriptors).expect("one descriptor");
    assert_eq!(sealed::read(picture, 64).expect("read"), b"\x89PNG");
    drop(surface);
    let (received, ended) = engine_side.join().expect("the engine's side");
    assert!(matches!(received, Command::Load(read) if read == load));
    assert!(ended, "the surface's end is read as the end");
}
